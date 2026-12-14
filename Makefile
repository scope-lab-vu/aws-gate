.PHONY: fmt lint test e2e client image-tag image tf-bootstrap tf-init tf-bootstrap-ecr tf-plan tf-apply tf-destroy-gate

PREFIX ?= aws-gate
REGION ?= us-east-1

# Evaluated only by the targets that use them (recursive `=`), so fmt/lint/test need no AWS creds.
# Looked up once on first use, then cached.
ACCOUNT_ID = $(eval ACCOUNT_ID := $(or $(shell aws sts get-caller-identity --query Account \
	--output text 2>/dev/null),$(error no AWS credentials; log in first)))$(ACCOUNT_ID)
REPO = $(ACCOUNT_ID).dkr.ecr.$(REGION).amazonaws.com/$(PREFIX)
# Content tag: changes only when an image input changes at HEAD. A missing input is an
# error, never a hash of git's error text (tags are immutable).
IMAGE_INPUTS = $(shell for p in src pyproject.toml uv.lock Dockerfile; do \
	git rev-parse --verify -q "HEAD:$$p" || echo MISSING; done)
IMAGE_TAG = $(if $(filter MISSING,$(IMAGE_INPUTS)),$(error commit src/, pyproject.toml, \
	uv.lock and Dockerfile first),$(shell echo $(IMAGE_INPUTS) | shasum -a 256 | cut -c1-16))
IMAGE_DIGEST = $(or $(filter sha256:%,$(shell aws ecr describe-images --region $(REGION) \
	--repository-name $(PREFIX) --image-ids imageTag=$(IMAGE_TAG) \
	--query 'imageDetails[0].imageDigest' --output text 2>/dev/null)),$(error no image \
	$(IMAGE_TAG) in ECR; run make image first))
TF_VARS = -var prefix=$(PREFIX) -var region=$(REGION)

fmt:
	uv run ruff format .
	uv run ruff check --fix .
	gofmt -w cmd
	terraform fmt -recursive terraform

lint:
	uv run ruff format --check .
	uv run ruff check .
	cd cmd/aws-gate && go vet ./... && test -z "$$(gofmt -l .)"
	terraform fmt -check -recursive terraform
	shellcheck -s sh install.sh

# Two pytest sessions: importing awscli redirects `import botocore` for the whole process.
# Terraform tests use their own data dir, so they never touch a deployment's backend.
test:
	uv run pytest
	uv run pytest tests/runner
	cd cmd/aws-gate && go test ./...
	TF_DATA_DIR=.terraform/test terraform -chdir=terraform/main init -backend=false -input=false >/dev/null
	TF_DATA_DIR=.terraform/test terraform -chdir=terraform/main test

# Needs E2E_INSTANCE_ID, optionally E2E_OTHER_INSTANCE_ID (real instances; calls use --dry-run).
e2e: client
	E2E=1 AWS_GATE_PREFIX=$(PREFIX) AWS_GATE_REGION=$(REGION) \
	AWS_GATE_URL=$$(terraform -chdir=terraform/main output -raw function_url) \
	E2E_TOKEN_IAM_PREFIX=$$(terraform -chdir=terraform/main output -raw token_iam_prefix 2>/dev/null) \
	uv run pytest tests/e2e -v

client:
	cd cmd/aws-gate && go build -ldflags "-X main.version=dev" -o ../../build/aws-gate .

image-tag:
	@echo $(IMAGE_TAG)

# Build from `git archive HEAD` so the image holds exactly what the tag describes.
image:
	@if aws ecr describe-images --region $(REGION) --repository-name $(PREFIX) \
		--image-ids imageTag=$(IMAGE_TAG) >/dev/null 2>&1; then \
		echo "$(REPO):$(IMAGE_TAG) already in ECR"; exit 0; fi; \
	aws ecr get-login-password --region $(REGION) | docker login --username AWS --password-stdin $(REPO) && \
	git archive HEAD | docker buildx build --platform linux/amd64 --provenance=false \
		-t $(REPO):$(IMAGE_TAG) --push -

# One local-state workspace per account, so each account's state bucket is tracked apart.
tf-bootstrap:
	terraform -chdir=terraform/bootstrap init
	terraform -chdir=terraform/bootstrap workspace select -or-create $(ACCOUNT_ID)
	terraform -chdir=terraform/bootstrap apply $(TF_VARS)

# Points the stack at the logged-in account's state bucket. The targets below rerun it, so
# switching AWS accounts can never apply one account's state to another.
tf-init:
	terraform -chdir=terraform/main init -reconfigure -input=false \
		-backend-config=bucket=$(PREFIX)-tfstate-$(ACCOUNT_ID) \
		-backend-config=key=$(PREFIX)/terraform.tfstate \
		-backend-config=region=$(REGION)

# First deploy only: the image repository must exist before `make image`.
tf-bootstrap-ecr: tf-init
	terraform -chdir=terraform/main apply $(TF_VARS) -target=module.gate.aws_ecr_repository.this

tf-plan: tf-init
	terraform -chdir=terraform/main plan $(TF_VARS) -var image_uri=$(REPO)@$(IMAGE_DIGEST)

tf-apply: tf-init
	terraform -chdir=terraform/main apply $(TF_VARS) -var image_uri=$(REPO)@$(IMAGE_DIGEST)

# Compromise response: replaces every role, both functions and the image repo, keeping the
# tokens table and the log groups. Then: make tf-bootstrap-ecr image tf-apply (revoked tokens
# stay revoked) and send token holders the new gate URL.
tf-destroy-gate: tf-init
	terraform -chdir=terraform/main destroy $(TF_VARS) -target=module.gate

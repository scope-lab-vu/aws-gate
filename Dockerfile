# One image for both functions; Terraform's image_config.command picks the handler
# (aws_gate_lambda.app.handler for the gate, aws_gate_lambda.runner.handler for the runner).
# Build context is `git archive HEAD` (make image), so only committed files are copied.
#
# Base images are pinned by digest, so the content tag (make image-tag hashes this file)
# changes when they do. To take base-image security patches, bump the digests:
#   docker buildx imagetools inspect public.ecr.aws/lambda/python:3.12
FROM public.ecr.aws/lambda/python:3.15@sha256:4cdee01db33189fe367533413b524b1c9a896940e0d05e4857e1ab1e710dc4c1

COPY --from=ghcr.io/astral-sh/uv:0.6.13@sha256:0b6dc79013b689f3bc0cbf12807cb1c901beaafe80f2ee10a1d76aa3842afb92 /uv /bin/uv

# Dependencies come exactly from the committed uv.lock. The build context is bind-mounted,
# so the source tree never lands in an image layer.
RUN --mount=type=bind,source=.,target=/tmp/build,rw cd /tmp/build \
    && uv export --frozen --no-dev --extra lambda --no-emit-project -o /tmp/requirements.txt \
    && uv pip install --system --no-cache -r /tmp/requirements.txt \
    && uv pip install --system --no-cache --no-deps . \
    && rm /tmp/requirements.txt

CMD ["aws_gate_lambda.app.handler"]

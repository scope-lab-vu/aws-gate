"""Runner Lambda: runs one locked-down AWS CLI v1 command with the request's narrowed creds.

Imports only awscli and the standard library. awscli bundles botocore and aliases
``import botocore`` to it; the real botocore (and boto3) must never load in this process.
"""

import os

_MISSING = "/var/task/.aws-gate-missing"  # read-only in Lambda, so nothing can be planted

os.environ.update(
    AWS_CONFIG_FILE="/dev/null",
    AWS_SHARED_CREDENTIALS_FILE="/dev/null",
    HOME=_MISSING,
    AWS_MAX_ATTEMPTS="2",
    AWS_RETRY_MODE="standard",
)
for _var in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):  # no profiles exist with /dev/null config
    os.environ.pop(_var, None)

import contextlib
import io
import logging
import re
import sys

import awscli
import awscli.help
import awscli.paramfile
import botocore  # awscli's bundled copy
import botocore.loaders
from awscli.alias import AliasLoader
from awscli.argprocess import ParamShorthandParser
from awscli.clidriver import CLIDriver
from awscli.customizations.argrename import register_arg_renames
from awscli.customizations.cliinputjson import register_cli_input_json
from awscli.customizations.cloudwatch import register_rename_otel_commands
from awscli.customizations.configservice.rename_cmd import register_rename_config
from awscli.customizations.ec2.addcount import register_count_events
from awscli.customizations.ec2.paginate import register_ec2_page_size_injector
from awscli.customizations.ec2.runinstances import register_runinstances
from awscli.customizations.ec2.secgroupsimplify import register_secgroup
from awscli.customizations.generatecliskeleton import register_generate_cli_skeleton
from awscli.customizations.globalargs import register_parse_global_args
from awscli.customizations.mturk import register_alias_mturk_command
from awscli.customizations.paginate import register_pagination
from awscli.customizations.removals import register_removals
from awscli.customizations.sagemaker import register_alias_sagemaker_runtime_command
from awscli.customizations.scalarparse import register_scalar_parser
from awscli.customizations.signin import register_alias_signin_command
from awscli.customizations.socialmessaging import (
    register_alias_socialmessaging_command,
)
from awscli.customizations.toplevelbool import register_bool_params
from awscli.customizations.utils import rename_command

_AWSCLI_DIR = os.path.dirname(awscli.__file__)
if not botocore.__file__.startswith(_AWSCLI_DIR + os.sep):
    raise RuntimeError(f"runner loaded a botocore outside awscli: {botocore.__file__}")

DOCS_URL = "https://docs.aws.amazon.com/cli/v1/reference/"
ALIAS_FILE = f"{_MISSING}/alias"

# Each audited for files, network, env and subprocesses (plan Decision 6).
ALLOWED_HANDLERS = (
    register_parse_global_args,
    register_pagination,
    register_ec2_page_size_injector,
    register_cli_input_json,
    register_generate_cli_skeleton,
    register_scalar_parser,
    register_bool_params,
    register_arg_renames,
    register_rename_config,
    register_removals,
    register_alias_mturk_command,
    register_alias_sagemaker_runtime_command,
    register_alias_signin_command,
    register_alias_socialmessaging_command,
    register_rename_otel_commands,
    register_count_events,
    register_runinstances,
    register_secgroup,
)
NEGATED_GLOBALS = ("verify_ssl", "sign_request")
# argparse dest -> the flag the user typed
REFUSED_GLOBALS = {
    "debug": "--debug",
    "endpoint_url": "--endpoint-url",
    "ca_bundle": "--ca-bundle",
    "profile": "--profile",
    "read_timeout": "--cli-read-timeout",
    "connect_timeout": "--cli-connect-timeout",
}
INVALID_CHOICE = re.compile(r"error: argument (command|operation): Invalid choice")
UNKNOWN_OPTIONS = re.compile(r"^Unknown options: ", re.MULTILINE)


def _help_url(event_class: str) -> str:
    if event_class == "aws":
        return DOCS_URL + "index.html"
    service, _, operation = event_class.partition(".")
    return f"{DOCS_URL}{service}/{operation or 'index'}.html"


def _no_help(self, args, parsed_globals):
    sys.stderr.write(f"help is not available through aws-gate; see {_help_url(self.event_class)}\n")
    return 252


# Once per container: no file:// or fileb:// reads, no help pager, no logger propagation.
awscli.paramfile.LOCAL_PREFIX_MAP.clear()
awscli.help.HelpCommand.__call__ = _no_help
for _name in ("awscli", "botocore", "urllib3"):
    logging.getLogger(_name).propagate = False
sys.argv[:] = ["aws"]
logger = logging.getLogger("aws_gate_runner")
LOADER = botocore.loaders.Loader(extra_search_paths=[os.path.join(_AWSCLI_DIR, "data")])


class Refused(Exception):
    """A gate policy refusal; the CLI prints it to stderr and exits 255."""


def _rename_commands(command_table, **kwargs):
    rename_command(command_table, "s3", "s3api")
    rename_command(command_table, "codedeploy", "deploy")


def _build_driver(credentials: dict, state: dict) -> CLIDriver:
    driver = CLIDriver()
    session = driver.session
    session.register_component("data_loader", LOADER)
    session.set_credentials(
        credentials["AccessKeyId"], credentials["SecretAccessKey"], credentials["SessionToken"]
    )
    driver.alias_loader = AliasLoader(ALIAS_FILE)

    def check_globals(parsed_args, **kwargs):
        # Any value counts, even "": the rule is that these stay unset.
        bad = [
            flag
            for dest, flag in REFUSED_GLOBALS.items()
            if getattr(parsed_args, dest) not in (None, False)
        ]
        bad += [
            f"--no-{n.replace('_', '-')}" for n in NEGATED_GLOBALS if not getattr(parsed_args, n)
        ]
        if bad:
            state["unsupported"] = True
            raise Refused(f"aws-gate does not allow {', '.join(bad)}")
        parsed_args.connect_timeout = 5
        parsed_args.read_timeout = 15

    def refuse_streaming(operation_model, **kwargs):
        m = operation_model
        if (
            m.has_streaming_input
            or m.has_streaming_output
            or m.has_event_stream_input
            or m.has_event_stream_output
        ):
            state["unsupported"] = True
            raise Refused(f"{m.name} streams data and isn't available through aws-gate")

    def mark_called(**kwargs):
        state["called"] = True

    emitter = session.get_component("event_emitter")
    emitter.register_first("top-level-args-parsed", check_globals)
    emitter.register("process-cli-arg", ParamShorthandParser())
    for register in ALLOWED_HANDLERS:
        register(emitter)
    emitter.register("building-command-table.main", _rename_commands)
    emitter.register("building-argument-table", refuse_streaming)
    emitter.register("before-call", mark_called)
    return driver


def handler(event, context=None):
    state = {"unsupported": False, "called": False}
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = _build_driver(event["credentials"], state).main(event["args"])
        except SystemExit as e:  # argparse errors and --version exit outside main's try
            rc = e.code if isinstance(e.code, int) else (0 if e.code is None else 255)
        except Exception as e:
            # Type only: the message or traceback could hold argument values.
            logger.error("runner error: %s", type(e).__name__)
            sys.stderr.write("aws-gate: internal error running the command\n")
            rc = 255
        finally:
            logging.getLogger("awscli").handlers.clear()  # set_stream_logger adds one per run
    stderr = err.getvalue()
    unsupported = (
        state["unsupported"]
        or (rc == 2 and bool(INVALID_CHOICE.search(stderr)))
        or (rc == 255 and not state["called"] and bool(UNKNOWN_OPTIONS.search(stderr)))
    )
    return {"stdout": out.getvalue(), "stderr": stderr, "exit_code": rc, "unsupported": unsupported}

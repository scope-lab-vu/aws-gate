"""``POST /vend``: the narrowed creds as ``credential_process`` JSON."""


def credential_process(credentials: dict) -> dict:
    return {
        "Version": 1,
        "AccessKeyId": credentials["AccessKeyId"],
        "SecretAccessKey": credentials["SecretAccessKey"],
        "SessionToken": credentials["SessionToken"],
        "Expiration": credentials["Expiration"].isoformat(),
    }

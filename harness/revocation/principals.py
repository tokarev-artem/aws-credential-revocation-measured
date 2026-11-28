"""Create and destroy the per-trial test principal.

Every trial gets a brand-new IAM user (and role, for role_session) so trials
never influence each other: deny policies and SCPs target a unique ARN.

cred_type:
  user_key      probes use the user's long-term access key
  role_session  the user's key assumes a per-trial role (not role chaining, so
                sessions can last up to 12 h); probes use the role session
"""
import json
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

PREFIX = "rev-"


@dataclass
class Principal:
    trial_id: str
    cred_type: str
    user_name: str
    user_arn: str
    access_key_id: str
    secret_access_key: str
    role_name: str | None = None
    role_arn: str | None = None
    creds: dict = field(default_factory=dict)  # what the probes use

    @property
    def target_kind(self):
        return "role" if self.cred_type == "role_session" else "user"

    @property
    def target_name(self):
        return self.role_name if self.cred_type == "role_session" else self.user_name

    @property
    def target_arn(self):
        return self.role_arn if self.cred_type == "role_session" else self.user_arn


def new_trial_id():
    return datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(2)


def _retry(fn, what, timeout=120, ok_codes=None, sleep=2):
    """Retry fn() through IAM eventual consistency on freshly created principals."""
    deadline = time.time() + timeout
    while True:
        try:
            return fn()
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if (ok_codes and code not in ok_codes) or time.time() > deadline:
                raise RuntimeError(f"{what} failed: {code}: {e}") from e
            time.sleep(sleep)


def create(iam, trial_id, cred_type, probe_policy_arn, method, session_seconds):
    name = PREFIX + trial_id
    tags = [
        {"Key": "Project", "Value": "iam-revocation-research"},
        {"Key": "Method", "Value": method},
        {"Key": "CredType", "Value": cred_type},
    ]
    user = iam.create_user(UserName=name, Tags=tags)["User"]
    iam.attach_user_policy(UserName=name, PolicyArn=probe_policy_arn)
    key = iam.create_access_key(UserName=name)["AccessKey"]

    p = Principal(
        trial_id=trial_id,
        cred_type=cred_type,
        user_name=name,
        user_arn=user["Arn"],
        access_key_id=key["AccessKeyId"],
        secret_access_key=key["SecretAccessKey"],
    )
    key_session = boto3.Session(
        aws_access_key_id=p.access_key_id,
        aws_secret_access_key=p.secret_access_key,
        region_name="eu-central-1",
    )
    key_sts = key_session.client("sts")
    # GetCallerIdentity needs no permissions: it only proves the key exists everywhere.
    _retry(key_sts.get_caller_identity, "new access key", ok_codes={"InvalidClientTokenId"})

    if cred_type == "user_key":
        p.creds = {"AccessKeyId": p.access_key_id, "SecretAccessKey": p.secret_access_key}
        return p

    role_name = name + "-r"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": p.user_arn}, "Action": "sts:AssumeRole"}
        ],
    }
    role = _retry(
        lambda: iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=json.dumps(trust),
            MaxSessionDuration=43200,
            Tags=tags,
        )["Role"],
        "create role",
        ok_codes={"MalformedPolicyDocument"},  # "Invalid principal" until the user propagates
    )
    iam.attach_role_policy(RoleName=role_name, PolicyArn=probe_policy_arn)
    p.role_name, p.role_arn = role_name, role["Arn"]

    sess = _retry(
        lambda: key_sts.assume_role(
            RoleArn=p.role_arn,
            RoleSessionName=trial_id,
            DurationSeconds=max(3600, min(43200, int(session_seconds))),
        )["Credentials"],
        "assume per-trial role",
        ok_codes={"AccessDenied"},
    )
    p.creds = {
        "AccessKeyId": sess["AccessKeyId"],
        "SecretAccessKey": sess["SecretAccessKey"],
        "SessionToken": sess["SessionToken"],
    }
    return p


def _ignore_missing(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("NoSuchEntity", "NoSuchEntityException"):
            raise


def delete_role(iam, role_name):
    names = (_ignore_missing(iam.list_role_policies, RoleName=role_name) or {}).get("PolicyNames", [])
    for n in names:
        _ignore_missing(iam.delete_role_policy, RoleName=role_name, PolicyName=n)
    attached = (_ignore_missing(iam.list_attached_role_policies, RoleName=role_name) or {}).get(
        "AttachedPolicies", []
    )
    for a in attached:
        _ignore_missing(iam.detach_role_policy, RoleName=role_name, PolicyArn=a["PolicyArn"])
    _ignore_missing(iam.delete_role_permissions_boundary, RoleName=role_name)
    _ignore_missing(iam.delete_role, RoleName=role_name)


def delete_user(iam, user_name):
    keys = (_ignore_missing(iam.list_access_keys, UserName=user_name) or {}).get(
        "AccessKeyMetadata", []
    )
    for k in keys:
        _ignore_missing(iam.delete_access_key, UserName=user_name, AccessKeyId=k["AccessKeyId"])
    names = (_ignore_missing(iam.list_user_policies, UserName=user_name) or {}).get("PolicyNames", [])
    for n in names:
        _ignore_missing(iam.delete_user_policy, UserName=user_name, PolicyName=n)
    attached = (_ignore_missing(iam.list_attached_user_policies, UserName=user_name) or {}).get(
        "AttachedPolicies", []
    )
    for a in attached:
        _ignore_missing(iam.detach_user_policy, UserName=user_name, PolicyArn=a["PolicyArn"])
    _ignore_missing(iam.delete_user_permissions_boundary, UserName=user_name)
    _ignore_missing(iam.delete_user, UserName=user_name)


def destroy(iam, p):
    if p.role_name:
        delete_role(iam, p.role_name)
    delete_user(iam, p.user_name)

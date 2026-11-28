"""The revocation methods under test.

revoke() returns local timestamps taken immediately before sending the API call
(t_send) and immediately after it returned successfully (t_return).
"""
import json
import time
from datetime import datetime, timezone

DENY_ALL_DOC = json.dumps(
    {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
)
AWS_DENY_ALL_ARN = "arn:aws:iam::aws:policy/AWSDenyAll"

METHODS = {
    "user_key": ["delete_key", "inline_deny", "managed_deny", "boundary", "scp"],
    "role_session": [
        "delete_key",  # delete the key that minted the session; does the session survive?
        "inline_deny",
        "managed_deny",
        "revoke_sessions",
        "boundary",
        "scp",
    ],
}


def validate(method, cred_type):
    if method not in METHODS.get(cred_type, []):
        raise ValueError(f"{method} is not valid for {cred_type}; valid: {METHODS[cred_type]}")


def _timed(fn):
    t_send = time.time()
    fn()
    return t_send, time.time()


def revoke(method, p, iam, org, target_account_id):
    """Apply the revocation. Returns {"t_send", "t_return", **extra}."""
    extra = {}
    kind, name, arn = p.target_kind, p.target_name, p.target_arn

    if method == "delete_key":
        call = lambda: iam.delete_access_key(UserName=p.user_name, AccessKeyId=p.access_key_id)

    elif method == "inline_deny":
        if kind == "user":
            call = lambda: iam.put_user_policy(
                UserName=name, PolicyName="RevocationDenyAll", PolicyDocument=DENY_ALL_DOC
            )
        else:
            call = lambda: iam.put_role_policy(
                RoleName=name, PolicyName="RevocationDenyAll", PolicyDocument=DENY_ALL_DOC
            )

    elif method == "managed_deny":
        if kind == "user":
            call = lambda: iam.attach_user_policy(UserName=name, PolicyArn=AWS_DENY_ALL_ARN)
        else:
            call = lambda: iam.attach_role_policy(RoleName=name, PolicyArn=AWS_DENY_ALL_ARN)

    elif method == "revoke_sessions":
        # Same policy the console's "Revoke active sessions" button writes.
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Action": "*",
                        "Resource": "*",
                        "Condition": {"DateLessThan": {"aws:TokenIssueTime": now}},
                    }
                ],
            }
        )
        extra["token_issue_cutoff"] = now
        call = lambda: iam.put_role_policy(
            RoleName=name, PolicyName="AWSRevokeOlderSessions", PolicyDocument=doc
        )

    elif method == "boundary":
        # A boundary with no Allow statements denies everything.
        if kind == "user":
            call = lambda: iam.put_user_permissions_boundary(
                UserName=name, PermissionsBoundary=AWS_DENY_ALL_ARN
            )
        else:
            call = lambda: iam.put_role_permissions_boundary(
                RoleName=name, PermissionsBoundary=AWS_DENY_ALL_ARN
            )

    elif method == "scp":
        doc = json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Action": "*",
                        "Resource": "*",
                        "Condition": {"ArnEquals": {"aws:PrincipalArn": arn}},
                    }
                ],
            }
        )
        # Creating an unattached SCP has no effect, so it stays outside the timed window.
        policy = org.create_policy(
            Name=f"rev-{p.trial_id}",
            Description="IAM revocation research trial (temporary)",
            Type="SERVICE_CONTROL_POLICY",
            Content=doc,
        )["Policy"]["PolicySummary"]
        extra["scp_id"] = policy["Id"]
        call = lambda: org.attach_policy(PolicyId=policy["Id"], TargetId=target_account_id)

    else:
        raise ValueError(method)

    t_send, t_return = _timed(call)
    return {"t_send": t_send, "t_return": t_return, **extra}


def cleanup_scp(org, scp_id, target_account_id):
    from botocore.exceptions import ClientError

    try:
        org.detach_policy(PolicyId=scp_id, TargetId=target_account_id)
    except ClientError as e:
        if e.response["Error"]["Code"] != "PolicyNotAttachedException":
            raise
    org.delete_policy(PolicyId=scp_id)

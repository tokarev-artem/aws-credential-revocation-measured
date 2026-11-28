"""Probe call definitions shared by the Lambda probe and the local orchestrator.

Every probe is a cheap, read-only call that requires an explicit IAM Allow.
(sts:GetCallerIdentity is deliberately NOT used: it succeeds even under Deny-all.)
"""
from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ReadTimeoutError,
)

SERVICES = ("s3", "dynamodb", "lambda", "ec2", "iam", "sts")
# Opt-in probes (pass via --services). s3_presigned fetches a presigned GetObject URL
# that was signed with the test credentials *before* revocation (targets["presigned_url"]).
EXTRA_SERVICES = ("s3_presigned",)

# No SDK retries: one probe == one HTTP request, so timestamps are honest.
CFG = Config(
    retries={"max_attempts": 1, "mode": "standard"},
    connect_timeout=2,
    read_timeout=4,
    max_pool_connections=2,
    tcp_keepalive=True,
)

THROTTLE_CODES = {
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "RequestLimitExceeded",
    "RequestThrottled",
    "SlowDown",
    "ProvisionedThroughputExceededException",
}

ERROR_CODES = {
    "InternalError",
    "InternalFailure",
    "ServiceUnavailable",
    "ServiceException",
    "ServiceUnavailableException",
}


CONN_MODES = ("reuse", "fresh")


def _client_kwargs(svc, region):
    if svc == "iam":
        return {}  # global endpoint
    if svc == "sts":
        return {"region_name": region, "endpoint_url": f"https://sts.{region}.amazonaws.com"}
    return {"region_name": region}


def _requests(targets):
    return {
        "s3": lambda c: c.get_object(Bucket=targets["bucket"], Key=targets["key"])["Body"].read(),
        "dynamodb": lambda c: c.get_item(TableName=targets["table"], Key={"pk": {"S": "probe"}}),
        "lambda": lambda c: c.invoke(FunctionName=targets["function"], Payload=b"{}"),
        "ec2": lambda c: c.describe_instances(MaxResults=5),
        "iam": lambda c: c.list_account_aliases(),
        "sts": lambda c: c.assume_role(
            RoleArn=targets["assume_role_arn"], RoleSessionName="probe", DurationSeconds=900
        ),
    }


class PresignedError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def presign(session, region, targets, expires=3600):
    """Sign a GetObject URL locally (no AWS call) with the session's credentials."""
    s3 = session.client("s3", region_name=region, config=Config(signature_version="s3v4"))
    return s3.generate_presigned_url(
        "get_object", Params={"Bucket": targets["bucket"], "Key": targets["key"]}, ExpiresIn=expires)


def _presigned_call(url, conn):
    import re

    import urllib3

    timeout = urllib3.Timeout(connect=2, read=4)
    pool = urllib3.PoolManager(maxsize=1, retries=False, timeout=timeout)

    def call():
        try:
            r = pool.request("GET", url, preload_content=True)
        except (urllib3.exceptions.ConnectTimeoutError, urllib3.exceptions.ReadTimeoutError) as e:
            raise ConnectTimeoutError(endpoint_url=url.split("?")[0]) from e
        finally:
            if conn == "fresh":
                pool.clear()  # next request opens a new TCP+TLS connection
        if r.status == 200:
            return r.data
        m = re.search(rb"<Code>([^<]+)</Code>", r.data or b"")
        raise PresignedError(m.group(1).decode() if m else f"HTTP{r.status}")
    return call


def build_calls(session_factory, region, targets, conn="reuse"):
    """Return {service: zero-arg callable} for one region.

    session_factory: () -> boto3.Session with the test credentials. Each service
      gets its own session, so callables are safe to run in separate threads.
    targets: {"bucket", "key", "table", "function", "assume_role_arn"}
    conn: "reuse" keeps one client (HTTP keep-alive connection pool) per service;
          "fresh" opens a new client + TCP/TLS connection for every request.
    """
    calls = {}
    for svc, req in _requests(targets).items():
        client = session_factory().client(svc, config=CFG, **_client_kwargs(svc, region))
        if conn == "reuse":
            calls[svc] = (lambda r, c: lambda: r(c))(req, client)
        else:
            # close() drops the client's connection pool; the next request opens a
            # new TCP+TLS connection. (Building a new client per request leaked
            # memory and OOM-killed the probe in the pilot.)
            def fresh(r=req, c=client):
                try:
                    return r(c)
                finally:
                    c.close()
            calls[svc] = fresh
    if targets.get("presigned_url"):
        calls["s3_presigned"] = _presigned_call(targets["presigned_url"], conn)
    return calls


def call_once(fn):
    """Run one probe, return a result code: 'OK' or the error code."""
    try:
        fn()
        return "OK"
    except ClientError as e:
        return e.response.get("Error", {}).get("Code") or "ClientError"
    except PresignedError as e:
        return e.code
    except (ConnectTimeoutError, ReadTimeoutError, EndpointConnectionError) as e:
        return "NET:" + type(e).__name__
    except Exception as e:  # noqa: BLE001 - we want every failure recorded, not raised
        return "EXC:" + type(e).__name__


def classify(code):
    """ok | denied | throttled | error"""
    if code == "OK":
        return "ok"
    if code in THROTTLE_CODES:
        return "throttled"
    if code in ERROR_CODES or code.startswith(("NET:", "EXC:", "HTTP5")):
        return "error"
    # AccessDenied, AccessDeniedException, UnauthorizedOperation,
    # InvalidClientTokenId, InvalidAccessKeyId, ExpiredToken, ...
    return "denied"

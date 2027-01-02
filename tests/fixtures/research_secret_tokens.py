"""Synthetic, unissued credential-shaped values for issue #2632 coverage."""

import base64
import zlib
from hashlib import sha256, sha512
from string import ascii_letters, ascii_lowercase, ascii_uppercase, digits

_ALPHANUMERIC = ascii_letters + digits
_STACKRADAR_BASE62 = digits + ascii_uppercase + ascii_lowercase


def _alphanumeric(seed, length):
    """Build deterministic high-entropy-looking test text, never an issued key."""
    stream = sha512(seed.encode("ascii")).digest()
    return "".join(
        _ALPHANUMERIC[value % len(_ALPHANUMERIC)] for value in stream[:length]
    )


def _tailscale_token(kind):
    key_id = _alphanumeric(f"synthetic-tailscale-id:{kind}", 12)
    secret = _alphanumeric(f"synthetic-tailscale-secret:{kind}", 32)
    return f"tskey-{kind}-k{key_id}CNTRL-{secret}"


def _base62_encode(value):
    if value == 0:
        return _STACKRADAR_BASE62[0]
    encoded = []
    while value:
        value, remainder = divmod(value, 62)
        encoded.append(_STACKRADAR_BASE62[remainder])
    return "".join(reversed(encoded))


def _stackradar_token(payload):
    checksum = _base62_encode(zlib.crc32(payload.encode("ascii")) & 0xFFFFFFFF)
    return "sr_api_" + payload + checksum.rjust(6, "0")


_labelbox_body = base64.urlsafe_b64encode(sha256(b"synthetic-labelbox-key").digest())
_recursion_body = base64.urlsafe_b64encode(sha256(b"synthetic-recursion-key").digest())

CREDENTIAL_CASES = (
    (
        "baseten-api-key",
        "Baseten API Key",
        f"b10_{_alphanumeric('synthetic-baseten-id', 8)}."
        f"{_alphanumeric('synthetic-baseten-secret', 32)}",
    ),
    (
        "labelbox-api-key",
        "Labelbox API Key",
        "lbx_" + _labelbox_body.decode("ascii").rstrip("="),
    ),
    (
        "recursion-api-key",
        "Recursion API Key",
        "rma_" + _recursion_body.decode("ascii").rstrip("="),
    ),
    (
        "supabase-project-api-key",
        "Supabase Project API Key",
        "sb_secret_" + _alphanumeric("synthetic-supabase-secret", 31),
    ),
    ("tailscale-api-key", "Tailscale API Key", _tailscale_token("api")),
    ("tailscale-auth-key", "Tailscale Auth Key", _tailscale_token("auth")),
    (
        "tailscale-oauth-client-secret",
        "Tailscale OAuth Client Secret",
        _tailscale_token("client"),
    ),
    (
        "tailscale-webhook-secret",
        "Tailscale Webhook Secret",
        _tailscale_token("webhook"),
    ),
)

LOW_ENTROPY_CASES = (
    ("baseten-api-key", "b10_" + "A" * 8 + "." + "A" * 32),
    ("labelbox-api-key", "lbx_" + "A" * 43),
    ("recursion-api-key", "rma_" + "A" * 43),
    ("supabase-project-api-key", "sb_secret_" + "A" * 31),
    ("tailscale-api-key", "tskey-api-k" + "A" * 12 + "CNTRL-" + "A" * 32),
    ("tailscale-auth-key", "tskey-auth-k" + "A" * 12 + "CNTRL-" + "A" * 32),
    (
        "tailscale-oauth-client-secret",
        "tskey-client-k" + "A" * 12 + "CNTRL-" + "A" * 32,
    ),
    (
        "tailscale-webhook-secret",
        "tskey-webhook-k" + "A" * 12 + "CNTRL-" + "A" * 32,
    ),
)

# Distinct from the #2632 cases, whose inventory is checked by existing CI smoke.
ISSUE_2943_CASES = (
    (
        "cal-api-key",
        "Cal.com API Key",
        "cal_live_" + sha256(b"synthetic-cal-key").hexdigest()[:32],
    ),
    (
        "jina-ai-api-key",
        "Jina AI API Key",
        "jina_" + _alphanumeric("synthetic-jina-key", 58) + "_-",
    ),
    (
        "daytona-api-key",
        "Daytona API Key",
        "dtn_" + sha256(b"synthetic-daytona-key").hexdigest(),
    ),
    (
        "tavily-api-key",
        "Tavily API Key",
        "tvly-" + _alphanumeric("synthetic-tavily-short", 32),
    ),
    (
        "tavily-api-key",
        "Tavily API Key",
        "tvly-"
        + _alphanumeric("synthetic-tavily-id", 6)
        + "-"
        + _alphanumeric("synthetic-tavily-long", 42),
    ),
)

# Distinct from the earlier review inventories; values are deterministic and
# synthetic, and are never issued credentials.
_discord_webhook_token = sha512(b"synthetic-discord-webhook").hexdigest()[:68]
ISSUE_3076_CASES = (
    (
        "firecrawl-api-key",
        "Firecrawl API Key",
        "fc-" + sha256(b"synthetic-firecrawl-key").hexdigest()[:32],
    ),
    (
        "e2b-api-key",
        "E2B API Key",
        "e2b_" + sha256(b"synthetic-e2b-key").hexdigest()[:40],
    ),
    (
        "discord-webhook-url",
        "Discord Webhook URL",
        "https://discord.com/api/v10/webhooks/123456789012345678/"
        + _discord_webhook_token,
    ),
)

# Distinct from the earlier review inventories; the checksum is computed from
# the synthetic payload and is never an issued credential.
ISSUE_3106_CASES = (
    (
        "stackradar-api-token",
        "StackRadar API Token",
        _stackradar_token(_alphanumeric("synthetic-stackradar-token", 37)),
    ),
)

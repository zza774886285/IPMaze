import base64 as _base64
import binascii
import hashlib
import os
from typing import Annotated, Any, ClassVar, Optional, List
from datetime import datetime, timezone
from uuid import UUID, uuid4
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
import re
import unicodedata
from collections import Counter

import email_validator as _email_validator

from sqlalchemy import Column, Index, JSON, UniqueConstraint, event, text
from sqlalchemy.orm import Session as _SASession
from sqlmodel import Field, SQLModel
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    EmailStr,
    Field as PydanticField,
    TypeAdapter,
    ValidationInfo,
    field_validator,
    model_validator,
)

from api_errors import ApiError, api_error, invalid
from db_types import UtcDateTime
import schema_doc
from schema_doc import SchemaDoc, enum_of


class RefusesNull:
    """Mixin for an update model (#478): an explicit null on a field whose
    column is NOT NULL is a 422 `field_not_nullable` naming the field —
    before, the commit refused it and the caller got a 409
    `integrity_violation` about its own input. Omitting the field still
    keeps the stored value (a before-validator never runs on a default).
    A route that gives null a meaning of its own (a site's `color`: "leave
    it") keeps the field out of `NOT_NULL`. `tests/test_null_on_required.py`
    derives the set from the tables, so a new required field can't be
    forgotten."""

    NOT_NULL: ClassVar[frozenset[str]] = frozenset()

    @field_validator("*", mode="before")
    @classmethod
    def _refuse_null_on_required(cls, value: Any, info: ValidationInfo) -> Any:
        if value is None and info.field_name in cls.NOT_NULL:
            raise invalid("field_not_nullable", field=info.field_name)
        return value


# =====================================================================
# Constants
# =====================================================================

# Tenant membership roles. A tenant is a shared workspace; every member
# holds exactly one role per tenant:
#   admin   → full control, including membership management
#   manager → read + write on resources, but cannot manage membership
#   viewer  → read-only
# Personal scope (no tenant) has no role and is always full-access for the
# owning user.
ROLE_ADMIN = "admin"
ROLE_MANAGER = "manager"
ROLE_VIEWER = "viewer"
ALLOWED_TENANT_ROLES = {ROLE_ADMIN, ROLE_MANAGER, ROLE_VIEWER}
# Roles a tenant service-account token may carry. `admin` is intentionally
# excluded: tokens are data-plane only (CRUD on resources), never control
# plane (membership / token management). The widest a token can go is
# `manager` (read + write); `viewer` is read-only.
ALLOWED_TOKEN_ROLES = {ROLE_MANAGER, ROLE_VIEWER}
# Scopes of a user's personal `ipmz_` API token (#319). `read` is refused on
# every non-safe method, whatever the route; `read-write` is the user's own
# power, capped by their role in a workspace.
API_TOKEN_SCOPE_READ = "read"
API_TOKEN_SCOPE_READ_WRITE = "read-write"
API_TOKEN_SCOPES = {API_TOKEN_SCOPE_READ, API_TOKEN_SCOPE_READ_WRITE}

ALLOWED_BANDS = {"2.4 Ghz", "5 Ghz", "6 Ghz"}
# The pre-shared-key schemes carry a password; an Enterprise (802.1X) one
# never does — every user signs in with their own credentials (#518).
PSK_SECURITY = {"WEP", "WPA", "WPA2", "WPA3", "WPA2/WPA3"}
ENTERPRISE_SECURITY = {"WPA2-Enterprise", "WPA3-Enterprise", "WPA2/WPA3-Enterprise"}
ALLOWED_SECURITY = PSK_SECURITY | ENTERPRISE_SECURITY
# Host categories:
#   physical → bare-metal machine
#   virtual  → VM / container running on a hypervisor
#
# Virtual IPs (floating / kube LB / Proxmox HA endpoints) used to be a third
# kind here; they now live in their own `Vip` table so the 1:1 IP relation
# is enforced by the data model itself instead of by ad-hoc UI validation.
ALLOWED_HOST_KINDS = {"physical", "virtual"}
HOST_KIND_DEFAULT = "physical"

# What a host IS for its owner (#211): the Hosts tree draws its icon and,
# inside a site's Standalone group, one sub-group per role. Optional (NULL =
# not set) and never inferred from the hostname. A CLOSED set because the
# icon and the grouping branch on it. Independent of `kind`. The order here
# is the order of the sub-groups.
HOST_ROLES = (
    "server", "storage", "power", "workstation", "printer",
    "media", "surveillance", "smart_home", "mobile", "other",
)
ALLOWED_HOST_ROLES = set(HOST_ROLES)

# Overlay shape. `mesh` = any-to-any (every WireGuard-derived overlay);
# `hub_spoke` = members reach each other only through a router (classic
# IPsec branch networks). It is a CLOSED set because topology.py branches
# on it when deriving site-to-site edges.
OVERLAY_TOPOLOGY_MESH = "mesh"
OVERLAY_TOPOLOGY_HUB_SPOKE = "hub_spoke"
ALLOWED_OVERLAY_TOPOLOGIES = {OVERLAY_TOPOLOGY_MESH, OVERLAY_TOPOLOGY_HUB_SPOKE}
OVERLAY_TOPOLOGY_DEFAULT = OVERLAY_TOPOLOGY_MESH

# What a node in an overlay IS, so servers and personal devices can be told
# apart. `server` = infrastructure, normally already a Host; `user_device` =
# a laptop/phone that joins the overlay without entering the inventory;
# `unknown` = the control plane cannot tell, or nobody said. NOT a vendor
# taxonomy - an integration maps its own notion onto these three.
OVERLAY_MEMBER_KIND_SERVER = "server"
OVERLAY_MEMBER_KIND_USER_DEVICE = "user_device"
OVERLAY_MEMBER_KIND_UNKNOWN = "unknown"
ALLOWED_OVERLAY_MEMBER_KINDS = {
    OVERLAY_MEMBER_KIND_SERVER,
    OVERLAY_MEMBER_KIND_USER_DEVICE,
    OVERLAY_MEMBER_KIND_UNKNOWN,
}
OVERLAY_MEMBER_KIND_DEFAULT = OVERLAY_MEMBER_KIND_UNKNOWN

# Network appliances (router / switch / access point) and their physical
# ports. Speeds/media mirror common SFP & copper options; a port plays an
# `access`, `uplink`, or `wan` role. `wan` is an external-facing port and is
# only valid on a router (enforced in the appliances router / importer, not
# in the per-field validator which has no access to the parent appliance).
ALLOWED_APPLIANCE_KINDS = {"router", "switch", "ap"}
# How an interface gets its address. A CLOSED set, like `Host.kind`: the
# validation branches on it. `static` = we own the address (it may still be
# absent on legacy rows); `dhcp` = a server on the network hands it out, so the
# row carries a network and no IP; `none` = this NIC has no address at all
# (#67: a bridge member, a VM uplink, a trunk port). `dhcp` and `none` are what
# finally tells those two apart — before this they were the same NULL.
ALLOWED_INTERFACE_ADDRESSING = {"static", "dhcp", "none"}
INTERFACE_ADDRESSING_DEFAULT = "static"

ALLOWED_PORT_SPEEDS = {
    "10M", "100M", "1G", "2.5G", "5G", "10G", "25G", "40G", "100G",
}
ALLOWED_PORT_MEDIA = {"RJ45", "SFP", "SFP+", "SFP28", "QSFP", "QSFP28", "LTE", "5G", "USB"}
# A cellular modem (#361): built in, or a SIM slot. It has no line speed to
# pick (the carrier decides it), no PoE, and it only ever faces outside: a
# cellular port is a `wan` port.
PORT_CELLULAR_MEDIA = {"LTE", "5G"}
# What each media can run at (#295) — what the cage really takes, not only its
# nominal speed: an SFP can be 100BASE-FX, an SFP+ cage commonly holds a 1G
# SFP, a QSFP28 a 40G QSFP+. PoE is copper only. A NULL speed or media is
# "not recorded" and goes with anything. Twin: `PORT_MEDIA_SPEEDS` in
# frontend/src/api/schemas.ts — keep the two in step.
PORT_MEDIA_SPEEDS: dict[str, tuple[str, ...]] = {
    "RJ45": ("10M", "100M", "1G", "2.5G", "5G", "10G"),
    "SFP": ("100M", "1G", "2.5G"),
    "SFP+": ("1G", "2.5G", "5G", "10G"),
    "SFP28": ("1G", "10G", "25G"),
    "QSFP": ("40G",),
    "QSFP28": ("40G", "100G"),
    "LTE": (),
    "5G": (),
    # A USB port (#513): a console, a storage stick, a modem dongle. No line
    # speed to pick, no PoE; unlike a cellular modem, any role.
    "USB": (),
}
PORT_POE_MEDIA = {"RJ45"}


def port_combination_invalid(speed: Optional[str], media: Optional[str], poe: Optional[bool], role: Optional[str] = None):
    """Why a port's speed / media / PoE (and role, for a cellular one) can't
    go together, as the `invalid()` error to raise, or None. ONE rule, shared
    by port create, the panel save's defaults and port update."""
    if media is None:
        return None
    if media in PORT_CELLULAR_MEDIA and role is not None and role != "wan":
        return invalid("port_cellular_wan_only", media=media)
    if speed is not None and speed not in PORT_MEDIA_SPEEDS[media]:
        return invalid(
            "port_speed_media_mismatch", media=media, speed=speed, speeds=", ".join(PORT_MEDIA_SPEEDS[media])
        )
    if poe and media not in PORT_POE_MEDIA:
        return invalid("port_poe_copper_only", media=media)
    return None


# `mgmt`: the out-of-band management port, often a lone one beside the
# data ports (drawn with its own label, never numbered on the panel).
ALLOWED_PORT_ROLES = {"access", "uplink", "wan", "mgmt"}
PORT_ROLE_DEFAULT = "access"
# An access point always has one uplink (its PoE-in / backhaul port). It is
# intrinsic — created with the AP, never counted as a "client port", not
# deletable — and lives at port number 0 so client ports keep numbering from
# 1 as on the device. 0 is reserved: it can't be created by hand.
AP_UPLINK_PORT_NUMBER = 0
AP_UPLINK_PORT_LABEL = "Uplink"

# Link-aggregation (bond / LAG) modes.
ALLOWED_BOND_MODES = {"lacp", "static", "active-backup"}
BOND_MODE_DEFAULT = "lacp"

# Audit-event categories. `security` covers auth + access-control events
# (login, membership/role/token changes); `application` covers ordinary
# resource CRUD.
ALLOWED_AUDIT_CATEGORIES = {"security", "application"}

_MAC_HEX = re.compile(r"^[0-9A-F]{12}$")
# Endpoint string for site-to-site VPNs: accepts a valid IP (IPv4/IPv6) or
# a hostname/FQDN (DDNS is common for IPSec setups, and WireGuard often
# uses private IPs over a transit network). The regex below is the
# standard "hostname per RFC 1123" pattern.
_FQDN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)

# Field length limits
# Upper bound on the base64 payload accepted for `User.avatar_base64`.
# ~75 KB of raw image (base64 inflates by 4/3) — a 128×128 JPEG at q=0.85
# is well under 15 KB, so this leaves plenty of headroom while keeping
# the user row small.
AVATAR_MAX_BASE64_CHARS = 100_000

# Upper bound for `Site.image_base64` (site photos are larger than
# avatars but must not balloon the SQLite row / the export document).
# ~375 KB of raw image.
SITE_IMAGE_MAX_BASE64_CHARS = 500_000

# Upper bound for `Site.icon_emoji`, in code points. One emoji grapheme is
# rarely more than 8 (a ZWJ couple with a kiss); 16 covers subdivision
# flags and skin-toned ZWJ families with room to spare.
SITE_EMOJI_MAX = 16

NAME_MAX = 120
HOSTNAME_MAX = 64
DESCRIPTION_MAX = 500
USERNAME_MAX = 64
PASSWORD_MAX = 128
# A Wi-Fi password encrypted in the browser (#351) is stored as an envelope
# (`WIFI_SECRET_PREFIX`…) far longer than the passphrase it holds: the column
# makes room for the envelope of a PASSWORD_MAX-char plaintext, while a
# plaintext password keeps the PASSWORD_MAX limit (`_check_wifi_password`).
WIFI_PASSWORD_STORED_MAX = 1024
SSID_MAX = 32
IP_MAX = 45            # supports IPv4 and IPv6 strings
SUBNET_MAX = 49        # supports CIDR notation up to IPv6
MAC_MAX = 17           # XX:XX:XX:XX:XX:XX
SECURITY_MAX = 24
BAND_MAX = 64
EMAIL_MAX = 320

_EMAIL_ADAPTER = TypeAdapter(EmailStr)


# =====================================================================
# Helpers
# =====================================================================

def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _normalize_ip(v: str) -> str:
    """Return the canonical string form of an IP address (raises ValueError)."""
    return str(ip_address(v))


def _normalize_ipv4(v: str) -> str:
    """Strictly-IPv4 variant of `_normalize_ip` — rejects IPv6 addresses.
    Used by Interface / Vip / Network where the rest of the data model
    (cross-resource IP collision checks, address map rendering, DHCP range
    arithmetic) assumes IPv4."""
    return str(IPv4Address(v))


def _normalize_ipv4_subnet(v: str) -> str:
    """Canonical IPv4 CIDR form of a subnet — rejects IPv6, like `_normalize_ipv4`."""
    return str(IPv4Network(v, strict=False))


# ---------------------------------------------------------------------
# Shared field types (#393): a check that more than one model runs is ONE
# Annotated type, so a create and an update model can't drift apart.
# `Optional[...]` around one skips the check for None, as the hand-written
# `if v is None: return v` used to. A type whose check turns a blank string
# into None is `Annotated[Optional[str], ...]` and used bare instead: inside
# `Optional[...]`, the field's `max_length` would run after it, on a None.
# ---------------------------------------------------------------------

class _OneOf(SchemaDoc):
    """A closed set: anything else is `code`, listing what is allowed. The
    schema's `enum` is the same set (#421), so the two can't drift."""

    def __init__(self, allowed, code: str):
        super().__init__(enum=sorted(allowed))

        def check(v):
            if v not in allowed:
                raise invalid(code, allowed=sorted(allowed))
            return v
        self._validator = AfterValidator(check)

    def __get_pydantic_core_schema__(self, source, handler):
        return self._validator.__get_pydantic_core_schema__(source, handler)


def _one_of(allowed, code: str) -> _OneOf:
    return _OneOf(allowed, code)


class _Within(SchemaDoc):
    """A bounded number: outside `lo`..`hi` is `code`. The schema's
    `minimum` / `maximum` are the same bounds (#421)."""

    def __init__(self, lo, hi, code: str):
        super().__init__(minimum=lo, maximum=hi)

        def check(v):
            if not lo <= v <= hi:
                raise invalid(code)
            return v
        self._validator = AfterValidator(check)

    def __get_pydantic_core_schema__(self, source, handler):
        return self._validator.__get_pydantic_core_schema__(source, handler)


def _within(lo, hi, code: str) -> _Within:
    return _Within(lo, hi, code)


def _normalized(normalize, code: str) -> AfterValidator:
    """`normalize` raises a plain ValueError; the API answers `code`."""
    def check(v):
        try:
            return normalize(v)
        except ValueError:
            raise invalid(code)
    return AfterValidator(check)


def _normalize_mac(v: str) -> str:
    """Return MAC in canonical AA:BB:CC:DD:EE:FF form (raises ValueError)."""
    cleaned = v.replace("-", "").replace(":", "").replace(" ", "").upper()
    if not _MAC_HEX.fullmatch(cleaned):
        raise invalid("mac_invalid")
    return ":".join(cleaned[i:i + 2] for i in range(0, 12, 2))


def _normalize_vpn_endpoint(v: str) -> str:
    """Accept an IPv4 / IPv6 address OR a valid hostname / FQDN.

    Returns the canonical IP form when possible, otherwise the trimmed
    hostname. Raises ValueError on anything else.
    """
    v = v.strip()
    if not v:
        raise invalid("vpn_endpoint_empty")
    try:
        return _normalize_ip(v)
    except ValueError:
        pass
    if not _FQDN_RE.fullmatch(v):
        raise invalid("vpn_endpoint_invalid")
    return v


def _is_supported_image(data: bytes) -> bool:
    """Magic-byte sniff for the formats the SPA can actually render as an
    avatar / site photo: PNG, JPEG, WebP."""
    return (
        data.startswith(b"\x89PNG\r\n\x1a\n")
        or data.startswith(b"\xff\xd8\xff")
        or (len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP")
    )


def normalize_base64_image(v, max_chars: int, label: str):
    """Validate + normalize a base64 image payload. Accepts None / empty /
    a raw base64 string / a `data:image/...;base64,...` URL. Always returns
    raw base64 (no `data:` prefix) or None, so storage stays uniform.
    The decoded bytes must look like a PNG / JPEG / WebP — the value is
    rendered back as an <img> data URL, so anything else (SVG with script,
    HTML, random binary) is rejected at the door."""
    if v is None or v == "":
        return None
    # Strip data-URL prefix if the client sent one.
    if v.startswith("data:"):
        comma = v.find(",")
        if comma == -1:
            raise invalid("image_data_url_invalid")
        v = v[comma + 1:]
    if len(v) > max_chars:
        raise invalid("image_too_large", label=label, max_chars=max_chars)
    try:
        decoded = _base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError) as exc:
        # `binascii.Error` is what `b64decode(..., validate=True)` raises
        # for bad alphabet / bad padding; `ValueError` covers the rare
        # case where the input isn't bytes-like. Anything else escapes
        # — a `MemoryError` here should not be silently turned into a
        # "validation failure" hiding the actual condition.
        raise invalid("image_base64_invalid", label=label) from exc
    if not _is_supported_image(decoded):
        raise invalid("image_type_unsupported", label=label)
    return v


def _normalize_avatar_base64(v):
    return normalize_base64_image(v, AVATAR_MAX_BASE64_CHARS, "Avatar")


def _normalize_site_image_base64(v):
    return normalize_base64_image(v, SITE_IMAGE_MAX_BASE64_CHARS, "Site image")


# Code points that are emoji on their own (the Unicode `Emoji` property,
# approximated by ranges: the stdlib has no emoji data). Deliberately
# excludes ASCII — digits, `#` and `*` only count as the base of a keycap.
_EMOJI_SINGLE = frozenset(
    (0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x2328, 0x23CF,
     0x24C2, 0x25B6, 0x25C0, 0x2934, 0x2935, 0x2B50, 0x2B55, 0x3030,
     0x303D, 0x3297, 0x3299)
)
_EMOJI_RANGES = (
    (0x2194, 0x2199), (0x21A9, 0x21AA), (0x231A, 0x231B),
    (0x23E9, 0x23F3), (0x23F8, 0x23FA), (0x25AA, 0x25AB),
    (0x25FB, 0x25FE), (0x2600, 0x27BF), (0x2B05, 0x2B07),
    (0x2B1B, 0x2B1C), (0x1F000, 0x1F1E5), (0x1F200, 0x1F3FA),
    (0x1F400, 0x1FAFF),
)
_REGIONAL_INDICATOR = (0x1F1E6, 0x1F1FF)
_SKIN_TONE = (0x1F3FB, 0x1F3FF)
_ZWJ = 0x200D
_VS16 = 0xFE0F
_KEYCAP = 0x20E3
_KEYCAP_BASES = frozenset(map(ord, "0123456789#*"))
_TAG_BLACK_FLAG = 0x1F3F4
_TAG_RANGE = (0xE0020, 0xE007E)
_TAG_CANCEL = 0xE007F


def _in(cp: int, rng: tuple[int, int]) -> bool:
    return rng[0] <= cp <= rng[1]


def _is_emoji_base(cp: int) -> bool:
    return cp in _EMOJI_SINGLE or any(_in(cp, r) for r in _EMOJI_RANGES)


def _is_single_emoji(s: str) -> bool:
    """True when `s` is exactly ONE emoji grapheme: a flag (two regional
    indicators), a keycap (`1️⃣`), a tag flag (🏴 + tags + cancel), or a
    ZWJ chain of emoji elements, each optionally followed by VS16 and/or
    a skin tone. Two emojis side by side, or any plain text, is False."""
    cps = [ord(c) for c in s]
    n = len(cps)
    if n == 0:
        return False
    # Flag: exactly two regional indicators.
    if _in(cps[0], _REGIONAL_INDICATOR):
        return n == 2 and _in(cps[1], _REGIONAL_INDICATOR)
    # Keycap: [0-9#*] VS16? U+20E3.
    if cps[0] in _KEYCAP_BASES:
        return cps[1:] in ([_KEYCAP], [_VS16, _KEYCAP])
    # Tag sequence (🏴󠁧󠁢󠁥󠁮󠁧󠁿): black flag, one or more tags, cancel tag.
    if cps[0] == _TAG_BLACK_FLAG and n > 2 and _in(cps[1], _TAG_RANGE):
        return cps[-1] == _TAG_CANCEL and all(
            _in(cp, _TAG_RANGE) for cp in cps[1:-1]
        )
    # ZWJ chain: element (ZWJ element)*.
    i = 0
    while True:
        if i >= n or not _is_emoji_base(cps[i]):
            return False
        i += 1
        if i < n and cps[i] == _VS16:
            i += 1
        if i < n and _in(cps[i], _SKIN_TONE):
            i += 1
        if i == n:
            return True
        if cps[i] != _ZWJ:
            return False
        i += 1


def normalize_site_emoji(v):
    """Validate + normalize `Site.icon_emoji`. None / blank → None;
    otherwise the stripped value must be exactly one emoji grapheme."""
    if v is None:
        return None
    if not isinstance(v, str):
        raise invalid("emoji_invalid")
    v = v.strip()
    if not v:
        return None
    if len(v) > SITE_EMOJI_MAX:
        raise invalid("emoji_too_long", max_chars=SITE_EMOJI_MAX)
    if not _is_single_emoji(v):
        raise invalid("emoji_invalid")
    return v


def normalize_email_address(v):
    """Validate + normalize an email address for storage.

    Accepts None / empty and returns None so callers can treat a blank form
    field as "clear the email" without extra branching.
    """
    if v is None:
        return None
    if not isinstance(v, str):
        raise invalid("email_not_string")
    v = v.strip()
    if not v:
        return None
    normalized = str(_EMAIL_ADAPTER.validate_python(v))
    if len(normalized) > EMAIL_MAX:
        raise invalid("email_too_long", max_chars=EMAIL_MAX)
    return normalized.lower()


def normalize_mailable_email_address(v):
    """`normalize_email_address` for an address IPMaze stores or mails to
    (#434): ASCII only. Many SMTP servers don't take an internationalised
    (SMTPUTF8) address, so a recovery or invitation mail to one would be
    lost without an error anyone sees. An international domain still works
    in its `xn--` form, kept as typed: the plain normalisation would decode
    it back into Unicode."""
    normalized = normalize_email_address(v)
    if normalized is None:
        return None
    typed = v.strip()
    if not typed.isascii():
        raise invalid("email_not_ascii")
    return _email_validator.validate_email(typed, check_deliverability=False).ascii_email.lower()


# GRAVATAR_ENABLED=false (#435): no avatar URL is ever built from an email,
# so neither the users' email hashes nor the visitors' addresses reach
# gravatar.com; the SPA shows the initials, and main.py's CSP drops the host.
GRAVATAR_ENABLED = os.getenv("GRAVATAR_ENABLED", "true").lower() == "true"


def build_gravatar_url(email: Optional[str], size: int = 128) -> Optional[str]:
    if not GRAVATAR_ENABLED:
        return None
    try:
        normalized = normalize_email_address(email)
    except ValueError:
        return None
    if normalized is None:
        return None
    digest = hashlib.md5(normalized.encode("utf-8")).hexdigest()
    return f"https://www.gravatar.com/avatar/{digest}?s={size}&d=identicon"


# =====================================================================
# USER
# =====================================================================

# The UI's languages (#330), a CLOSED set: the SPA ships one catalog per
# entry (frontend/src/i18n). NULL on the account = follow the browser.
UI_LANGUAGES = ("en", "it", "de", "fr", "es", "pt", "zh")  # pt = Brazilian Portuguese, zh = Simplified Chinese


def _validate_ui_language(v):
    if v is not None and v not in UI_LANGUAGES:
        raise invalid("language_invalid", allowed=list(UI_LANGUAGES))
    return v


Avatar = Annotated[Optional[str], AfterValidator(_normalize_avatar_base64)]
Email = Annotated[
    Optional[str], AfterValidator(normalize_mailable_email_address),
    SchemaDoc(format="email", blank_ok=True, description=(
        "ASCII only (an international domain in its `xn--` form). "
        "Blank clears it; surrounding spaces are trimmed."
    )),
]


# ---- Usernames (#472) -------------------------------------------------
# Characters a username can't hold: controls (a newline forges a line in the
# text log), invisible format characters (a zero-width space makes a
# look-alike), separators and private / surrogate code points.
USERNAME_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})


def username_key(name: str) -> str:
    """What makes two usernames the same one: `Alice`, `alice` and the
    full-width `ａｌｉｃｅ` are one name (NFKC, then case-folded)."""
    return unicodedata.normalize("NFKC", name).casefold()


def check_username(name: str) -> str:
    """A username someone types: trimmed, not blank, no `@` (an identifier
    with one is read as an email by the invitation and reset forms, so the
    account could never be found by it) and none of the characters above.
    Raises `invalid("username_invalid")`."""
    name = name.strip()
    if not name or len(name) > USERNAME_MAX or "@" in name or any(
        unicodedata.category(ch) in USERNAME_FORBIDDEN_CATEGORIES for ch in name
    ):
        raise invalid("username_invalid")
    return name


def trim_username(value: Any) -> Any:
    """The trim, BEFORE the field's length bounds (#481): they measure the
    name that would be stored, so 64 characters and a trailing space fit. A
    name of nothing but spaces is refused here, as what it is, rather than
    as a string too short."""
    if not isinstance(value, str):
        return value
    name = value.strip()
    if value and not name:
        raise invalid("username_invalid")
    return name


Username = Annotated[
    str, BeforeValidator(trim_username), AfterValidator(check_username),
    SchemaDoc(description=(
        "Surrounding spaces are trimmed; no `@` and no control characters. "
        "Unique regardless of case."
    )),
]


class UserBase(SQLModel):
    username: str = Field(unique=True, index=True, max_length=USERNAME_MAX)
    full_name: Optional[str] = Field(default=None, max_length=NAME_MAX)
    email: Email = Field(default=None, max_length=EMAIL_MAX)
    avatar_base64: Avatar = None


class User(UserBase, table=True):
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # `username_key(username)`, unique (#472): no two accounts whose names
    # differ only in case. Written by the mapper events below, never by hand.
    # NULL only on an account that already shared its key with an older one
    # when the rule arrived: it keeps its name and still signs in, and
    # `usernames.username_taken` still counts it.
    username_key: Optional[str] = Field(default=None, unique=True, index=True)
    # The PERSONAL scope's Wi-Fi vault (#351), like `Tenant.wifi_vault`.
    # Never in `UserRead`: `GET /api/wifi-vault` is the one way to read it.
    wifi_vault: Optional[dict] = Field(
        default=None, sa_column=Column("wifi_vault", JSON, nullable=True)
    )
    # Nullable: only local-auth users have a password hash. OIDC-provisioned
    # users are identified by `oidc_sub` instead and have password_hash=None.
    password_hash: Optional[str] = Field(default=None, max_length=255)
    # Stable subject identifier from the IdP (the ID token's `sub` claim).
    # Indexed + unique so an OIDC identity can never map to two local users.
    # NULL for users created via local auth.
    oidc_sub: Optional[str] = Field(
        default=None, index=True, unique=True, max_length=255
    )
    # The workspace the user lands in on login: NULL = Personal scope, else a
    # tenant they belong to. Validated at write time (must be a current
    # membership); `ondelete=SET NULL` means a deleted tenant — or a revoked
    # membership followed by tenant deletion — silently reverts to Personal.
    # A membership revoked while the tenant survives is caught on login by the
    # frontend reconciling this id against the live membership list.
    default_tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="SET NULL"
    )
    # "Don't show me Personal" (#294): a UI preference, never a scope rule —
    # a request without X-Tenant-ID still works in personal scope. Set only
    # while Personal is empty and the default is a tenant; UserRead returns
    # the EFFECTIVE value (`personal_hidden` in routers/users.py), so Personal
    # comes back on its own once it holds a row or the default is gone.
    hide_personal_workspace: bool = Field(
        default=False, nullable=False, sa_column_kwargs={"server_default": "0"}
    )
    # The UI language (#330), one of UI_LANGUAGES; NULL = the browser's.
    language: Optional[str] = Field(default=None, max_length=8)
    # Session revocation epoch. The current value is embedded in every JWT
    # as the "sv" claim; verify_jwt rejects cookies whose claim doesn't
    # match the row. Incrementing it (password change, POST
    # /api/users/me/logout-all) instantly invalidates every outstanding
    # session cookie. Static `ipmz_` API tokens are unaffected.
    # server_default mirrors the migration that added the column (existing
    # rows needed a value for the NOT NULL ALTER). Declaring it here keeps
    # autogenerate from proposing to drop it on every new revision.
    session_version: int = Field(
        default=0, nullable=False, sa_column_kwargs={"server_default": "0"}
    )
    # ---- Two-factor authentication (local users only; see mfa.py) ----
    # base32 TOTP secret. Cleartext on purpose: encrypting it under
    # SECRET_KEY would turn a key rotation into a lockout of every enrolled user. Set with mfa_enabled=False means the
    # enrolment is pending (QR shown, code not yet confirmed).
    mfa_secret: Optional[str] = Field(default=None, max_length=64)
    mfa_enabled: bool = Field(
        default=False, nullable=False, sa_column_kwargs={"server_default": "0"}
    )
    mfa_enabled_at: Optional[datetime] = Field(default=None, sa_type=UtcDateTime)
    # JSON list of SHA-256 hex digests of the UNUSED recovery codes.
    mfa_recovery_codes: Optional[str] = Field(default=None)
    # TOTP time-step of the last accepted code — replay guard.
    mfa_last_used_step: Optional[int] = Field(default=None)
    # ---- Password recovery (local users only; see password_reset.py) ----
    # SHA-256 of the emailed reset token — the token itself is never stored.
    # Single-use, replaced by every new request, cleared on success.
    password_reset_token_hash: Optional[str] = Field(default=None, index=True, max_length=64)
    password_reset_expires_at: Optional[datetime] = Field(default=None, sa_type=UtcDateTime)
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    # When a sign-in last completed (#380), written by `mark_signed_in`
    # (dependencies.py) where a NEW session is issued — never by enabling
    # MFA, which re-issues the current one. NULL = none recorded yet.
    # Here, not on UserBase: no API model shows or accepts it.
    last_login_at: Optional[datetime] = Field(default=None, sa_type=UtcDateTime)


class UserRead(UserBase):
    id: UUID
    gravatar_url: Optional[str] = None
    default_tenant_id: Optional[UUID] = None
    # Effective: the preference AND an empty Personal AND a default tenant.
    hide_personal_workspace: bool = False
    # Whether Personal holds no row at all: the SPA's switch is disabled
    # otherwise (hiding a workspace with data in it would lose it from view).
    personal_workspace_empty: bool = True
    mfa_enabled: bool = False
    language: Optional[str] = None
    created_at: datetime
    updated_at: datetime


@event.listens_for(User, "before_insert")
def _username_key_on_insert(_mapper, _conn, user: "User") -> None:
    user.username_key = username_key(user.username)


@event.listens_for(User, "before_update")
def _username_key_on_rename(_mapper, _conn, user: "User") -> None:
    # Only on a rename: a legacy duplicate (key NULL) saving anything else
    # must not collide with the older account holding its key.
    from sqlalchemy import inspect as _inspect
    if _inspect(user).attrs.username.history.has_changes():
        user.username_key = username_key(user.username)


class UserUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"username"})
    # Only trimmed here (before the bounds, #481): the rules
    # (`check_username`) apply in the route, and only to a NEW name — a
    # profile save that resends a name stored before them (#472) must not be
    # refused.
    username: Optional[Annotated[str, BeforeValidator(trim_username)]] = Field(
        default=None, min_length=1, max_length=USERNAME_MAX
    )
    full_name: Optional[str] = Field(default=None, max_length=NAME_MAX)
    email: Email = Field(default=None, max_length=EMAIL_MAX)
    avatar_base64: Avatar = None
    default_tenant_id: Optional[UUID] = None
    hide_personal_workspace: Optional[bool] = None
    # null = follow the browser (an explicit null clears it).
    language: Optional[Annotated[str, enum_of(UI_LANGUAGES)]] = None
    # Re-authentication, never stored (#306): a local account changing its
    # email sends its current password with it.
    current_password: Optional[str] = Field(default=None, max_length=PASSWORD_MAX)

    @field_validator("language")
    @classmethod
    def _validate_language(cls, v):
        return _validate_ui_language(v)


# =====================================================================
# TENANT — a shared workspace. Resources owned by a tenant are visible to
# every member according to their role (see ALLOWED_TENANT_ROLES). A user
# can belong to many tenants; membership + role live in TenantMembership.
#
# Resources with `tenant_id IS NULL` are "personal scope": private to their
# owning user, exactly as before multi-tenancy existed.
# =====================================================================

class TenantBase(SQLModel):
    name: str = Field(max_length=NAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)


class Tenant(TenantBase, table=True):
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # The workspace's Wi-Fi vault (#351, `WifiVaultParams` as JSON), NULL =
    # passwords in plain text. On the tenant, not a row of its own: it dies
    # with the workspace, never with the admin who switched it on.
    wifi_vault: Optional[dict] = Field(
        default=None, sa_column=Column("wifi_vault", JSON, nullable=True)
    )
    # Two-factor policy (#414): when true, a LOCAL account without MFA is
    # refused this workspace (data and administration alike) until it turns
    # MFA on — `workspace_mfa_gap` in dependencies.py. Set with
    # `PUT /api/tenants/{id}/mfa-policy`, never through the tenant update.
    require_mfa: bool = Field(
        default=False, nullable=False, sa_column_kwargs={"server_default": "0"}
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class TenantCreate(TenantBase):
    pass


class TenantRead(TenantBase):
    id: UUID
    require_mfa: bool = False
    created_at: datetime
    updated_at: datetime


class TenantUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"name"})
    name: Optional[str] = Field(default=None, max_length=NAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)


TenantRole = Annotated[str, _one_of(ALLOWED_TENANT_ROLES, "tenant_role_invalid")]


class TenantMembership(SQLModel, table=True):
    """A user's membership of a tenant, with their role in that tenant.
    Unique on (tenant_id, user_id): a user holds at most one role per
    tenant."""
    __tablename__ = "tenant_membership"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "user_id", name="uq_membership_tenant_user"
        ),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    tenant_id: UUID = Field(
        foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    user_id: UUID = Field(
        foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    role: TenantRole = Field(max_length=10)
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class TenantMemberRead(BaseModel):
    """A row for the tenant "members" UI: the membership role joined with
    the member's identity fields."""
    user_id: UUID
    username: str
    full_name: Optional[str] = None
    email: Optional[str] = None
    role: str
    # Surfaced so the members UI can render the same avatar treatment as the
    # rest of the app (uploaded avatar → Gravatar → initials).
    avatar_base64: Optional[str] = None
    gravatar_url: Optional[str] = None


class TenantWithRoleRead(TenantRead):
    """A tenant the caller belongs to, annotated with the caller's role.
    Used by the "list my tenants" endpoint."""
    role: str
    # True when the workspace requires MFA and the caller hasn't turned it
    # on (#414): listed, so the switcher can say why, but closed to them.
    mfa_blocked: bool = False


class TenantMfaPolicy(SQLModel):
    """`PUT /api/tenants/{id}/mfa-policy` (#414)."""
    require_mfa: bool


class TenantInvitation(SQLModel, table=True):
    """A PENDING invitation to a workspace (#304). Accept, decline, cancel
    and expiry delete the row; the history is in the audit log.
    ``invitee_user_id`` is fixed at creation (the account that sees it in
    the app); ``token_hash`` is the SHA-256 of the emailed link's token,
    NULL when nothing was emailed."""
    __tablename__ = "tenant_invitation"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_tenant_invitation_token_hash"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    tenant_id: UUID = Field(
        foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    role: TenantRole = Field(max_length=10)
    identifier: str = Field(max_length=EMAIL_MAX)
    email: Optional[str] = Field(default=None, max_length=EMAIL_MAX)
    invitee_user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    token_hash: Optional[str] = Field(default=None, max_length=64)
    signup_allowed: bool = Field(default=False)
    invited_by_user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    expires_at: datetime = Field(nullable=False, sa_type=UtcDateTime)


class InvitationCreate(BaseModel):
    identifier: str = Field(min_length=1, max_length=EMAIL_MAX)
    role: TenantRole


class TenantInvitationRead(BaseModel):
    id: UUID
    identifier: str
    role: str
    invited_by: Optional[str] = None
    created_at: datetime
    expires_at: datetime


class MyInvitationRead(BaseModel):
    id: UUID
    tenant_id: UUID
    tenant_name: str
    invited_by: Optional[str] = None
    role: str
    expires_at: datetime


class InvitationLinkRead(BaseModel):
    tenant_name: str
    invited_by: Optional[str] = None
    role: str
    email: Optional[str] = None
    expires_at: datetime
    can_register: bool
    bound: bool


class InvitationToken(BaseModel):
    token: str = Field(min_length=1, max_length=128)


class InvitationRegister(BaseModel):
    token: str = Field(min_length=1, max_length=128)
    username: Username = Field(min_length=1, max_length=USERNAME_MAX)
    password: str = Field(min_length=1, max_length=PASSWORD_MAX)
    full_name: Optional[str] = Field(default=None, max_length=NAME_MAX)


class MemberRoleUpdate(BaseModel):
    role: TenantRole


# =====================================================================
# TENANT SERVICE-ACCOUNT TOKEN — a long-lived `ipmzt_` credential scoped to
# a single tenant, carrying a fixed data-plane role (manager or viewer).
# Lets automation (CI, scripts, agents) act inside a tenant without a user
# account. Resources created via a token have `user_id IS NULL` and an audit
# pointer (`created_by_token_id`) back to the token row. Like a user's
# personal `ipmz_` tokens (`UserApiToken`, #319), only the SHA-256 is stored
# (#323): the token is shown once, in the response that creates it.
# =====================================================================

TokenRole = Annotated[str, _one_of(ALLOWED_TOKEN_ROLES, "token_role_invalid")]


class TenantToken(SQLModel, table=True):
    __tablename__ = "tenant_token"
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    tenant_id: UUID = Field(
        foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    name: str = Field(max_length=NAME_MAX)
    role: TokenRole = Field(max_length=10)
    # SHA-256 hex of the `ipmzt_…` token (`dependencies.hash_api_token`) —
    # the lookup key. Last 4 characters kept to tell tokens apart.
    token_hash: str = Field(index=True, unique=True, max_length=64)
    hint: str = Field(max_length=8)
    # Written at most once a minute (dependencies.touch_last_used).
    last_used_at: Optional[datetime] = Field(default=None, sa_type=UtcDateTime)
    # Who minted the token. SET NULL if that user is later deleted — the
    # token keeps working; we just lose the "created by" attribution.
    created_by: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class TenantTokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=NAME_MAX)
    role: TokenRole


class TenantTokenRead(BaseModel):
    id: UUID
    tenant_id: UUID
    name: str
    role: str
    hint: str
    created_by: Optional[UUID] = None
    created_at: datetime
    last_used_at: Optional[datetime] = None


class TenantTokenCreated(TenantTokenRead):
    # The token itself, in the create response only (#323).
    token: str


class TenantTokenUpdate(RefusesNull, BaseModel):
    """Partial update: rename and/or switch role (manager<->viewer). The
    token value itself is immutable — rotate by deleting + re-minting."""
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"name", "role"})
    name: Optional[str] = Field(default=None, min_length=1, max_length=NAME_MAX)
    role: Optional[TokenRole] = None


# =====================================================================
# SITE
# =====================================================================

# A site's colour (#247): a CLOSED set of palette keys, stored, never hashed
# (sites are few, and a hash can land two of them on one colour). The SPA
# draws each key with two hand-picked values, one per theme (`--site-<key>`
# in globals.css). Kept apart from the fixed categorical colours (host
# green, appliance orange, VIP pink, LAG cyan) and never the accent.
SITE_COLORS = ("blue", "yellow", "red", "lime", "stone", "slate")


def next_site_color(in_use) -> str:
    """The least-used colour among `in_use` (the scope's sites), ties broken
    by palette order: what a site gets when nobody picked one. A `Counter` is
    read as the tally it is (#570)."""
    counts = Counter(in_use)
    return min(SITE_COLORS, key=lambda c: (counts[c], SITE_COLORS.index(c)))


def _validate_site_color(v):
    if v is not None and v not in SITE_COLORS:
        raise invalid("site_color_invalid", allowed=list(SITE_COLORS))
    return v


def _check_last_seen(v: datetime) -> datetime:
    # Stored in UTC (`UtcDateTime`), where the first and last hours of the
    # calendar don't exist for every offset (#562).
    try:
        if v.tzinfo is not None:
            v.astimezone(timezone.utc)
    except OverflowError:
        raise invalid("last_seen_out_of_range")
    return v


LastSeen = Annotated[datetime, AfterValidator(_check_last_seen)]


def _check_bandwidth(v):
    if v < 0:
        raise invalid("bandwidth_negative")
    return v


def _check_public_subnet(v):
    if v is None or v == "":
        return None
    try:
        ip_network(v, strict=False)
    except ValueError:
        raise invalid("public_subnet_invalid")
    return v


# Finite (#548): `1e999` in JSON is Infinity, which no export can write.
FiniteFloat = Annotated[float, PydanticField(allow_inf_nan=False)]
Bandwidth = Annotated[FiniteFloat, AfterValidator(_check_bandwidth)]
Latitude = Annotated[float, _within(-90, 90, "latitude_out_of_range")]
Longitude = Annotated[float, _within(-180, 180, "longitude_out_of_range")]
PublicSubnet = Annotated[Optional[str], AfterValidator(_check_public_subnet), schema_doc.CIDR_ANY.but(blank_ok="empty")]
SiteColor = Annotated[str, AfterValidator(_validate_site_color), enum_of(SITE_COLORS)]
SiteEmoji = Annotated[Optional[str], BeforeValidator(normalize_site_emoji)]
SiteImage = Annotated[
    Optional[str], AfterValidator(_normalize_site_image_base64),
    SchemaDoc(description=(
        f"A PNG, JPEG or WebP photo, base64 (a `data:image/...;base64,` URL is accepted), "
        f"at most {SITE_IMAGE_MAX_BASE64_CHARS} characters. Blank removes it."
    )),
]


def validate_site_position(latitude: Optional[float], longitude: Optional[float]) -> None:
    """A site's position is both coordinates or neither (#572), ONE copy: the
    create model's validator, which the import runs too, and the update route
    on the row it would store."""
    if (latitude is None) != (longitude is None):
        raise invalid("site_position_incomplete")


class SiteBase(SQLModel):
    name: str = Field(max_length=NAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    # Optional, both or neither (#572): a site nobody placed is not at 0,0.
    latitude: Optional[Latitude] = None
    longitude: Optional[Longitude] = None
    image_base64: SiteImage = None
    # One emoji shown instead of the photo — the two are mutually
    # exclusive (enforced in routers/sites.py, not here, so an import
    # carrying both can drop the emoji instead of failing).
    icon_emoji: SiteEmoji = Field(default=None, max_length=SITE_EMOJI_MAX)
    download_mbps: Optional[Bandwidth] = None
    upload_mbps: Optional[Bandwidth] = None
    # Public IPv4 range assigned to this site (e.g. "198.51.100.0/29" or
    # "203.0.113.42/32" for a single IP). Optional — many homelabs have
    # only a dynamic CGNAT address and no public range.
    public_subnet: PublicSubnet = Field(default=None, max_length=SUBNET_MAX)
    # Opt-in alert (#190): true = "a speedtest agent should be reporting
    # here", and only then does a missing or stale speedtest raise a
    # warning in the SPA. Off (the default) the site simply shows its
    # speedtest history when there is one and nothing when there isn't —
    # integration data is shown only when it exists. A report is accepted
    # either way. The server_default mirrors the #190 migration.
    speedtest_expected: bool = Field(
        default=False, nullable=False, sa_column_kwargs={"server_default": "0"}
    )
    # A cloud provider's region (#528): its machines run on infrastructure
    # nobody records, so a VM there has no node and a server no cable —
    # not a gap. Nothing else branches on it.
    cloud: bool = Field(default=False, nullable=False, sa_column_kwargs={"server_default": "0"})
    # NULL only in a request (the router assigns `next_site_color`) or in
    # data written around the API; the SPA draws a missing one as slate.
    color: Optional[SiteColor] = Field(default=None, max_length=10)


class Site(SiteBase, table=True):
    # Uniqueness is per OWNING SCOPE via two partial unique indexes: per-user
    # for personal rows (tenant_id IS NULL) and per-tenant for tenant rows
    # (tenant_id IS NOT NULL). A tenant therefore can't hold two same-named
    # sites even when created by different members, while personal and tenant
    # namespaces stay independent. Same pattern on Host, Vip, Label, Cluster;
    # Network has only the personal index (see its note).
    __table_args__ = (
        Index(
            "uq_site_personal_name", "user_id", "name",
            unique=True, sqlite_where=text("tenant_id IS NULL"),
            postgresql_where=text("tenant_id IS NULL"),
        ),
        Index(
            "uq_site_tenant_name", "tenant_id", "name",
            unique=True, sqlite_where=text("tenant_id IS NOT NULL"),
            postgresql_where=text("tenant_id IS NOT NULL"),
        ),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Audit link to the tenant service-account token that created this row,
    # if any. NULL for rows created by a real user. SET NULL on token delete
    # so the row survives, just loses the provenance pointer.
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    # Last public IP reported by the speedtest agent for this site.
    # Updated server-side via `POST /api/sites/{id}/agent/report`; NOT
    # exposed on SiteBase / SiteCreate / SiteUpdate so a regular PUT
    # can't overwrite it.
    current_public_ip: Optional[str] = Field(default=None, max_length=IP_MAX)
    public_ip_updated_at: Optional[datetime] = Field(
        default=None, sa_type=UtcDateTime
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class SiteCreate(SiteBase):
    # Not on SiteBase: SiteRead inherits it, and a row written around the API
    # must still be readable.
    @model_validator(mode="after")
    def _validate_position(self):
        validate_site_position(self.latitude, self.longitude)
        return self


class SiteRead(SiteBase):
    id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    # Read-only mirrors of the Site table fields above — surfaced on
    # the wire so the SPA can render the "Current public IP" row, but
    # not present on SiteBase/SiteCreate/SiteUpdate, so PUT can't
    # rewrite them.
    current_public_ip: Optional[str] = None
    public_ip_updated_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime
    # Latest speedtest, attached server-side by /api/sites list+detail
    # endpoints so the SPA can fall back to measured bandwidth on the
    # Site card when subscribed values are unset. Forward-referenced
    # because SiteSpeedtestRead is declared further down in this file;
    # SiteRead.model_rebuild() is called at the bottom to resolve it.
    latest_speedtest: Optional["SiteSpeedtestRead"] = None


class SiteUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"name", "speedtest_expected", "cloud"})
    name: Optional[str] = Field(default=None, max_length=NAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    # Null clears; one alone is judged on the resulting row, by the route.
    latitude: Optional[Latitude] = None
    longitude: Optional[Longitude] = None
    image_base64: SiteImage = None
    icon_emoji: SiteEmoji = Field(default=None, max_length=SITE_EMOJI_MAX)
    download_mbps: Optional[Bandwidth] = None
    upload_mbps: Optional[Bandwidth] = None
    public_subnet: PublicSubnet = Field(default=None, max_length=SUBNET_MAX)
    # Omitted = unchanged; null is refused, so the schema doesn't offer it.
    speedtest_expected: Annotated[Optional[bool], schema_doc.NOT_NULL] = None
    cloud: Annotated[Optional[bool], schema_doc.NOT_NULL] = None
    color: Optional[SiteColor] = Field(default=None, max_length=10)

    @field_validator("cloud")
    @classmethod
    def _validate_cloud(cls, v):
        # Omit it to leave it alone; an explicit null would hit NOT NULL.
        if v is None:
            raise invalid("site_cloud_invalid")
        return v

    @field_validator("speedtest_expected")
    @classmethod
    def _validate_speedtest_expected(cls, v):
        # Omit it to leave it alone; an explicit null would hit NOT NULL.
        if v is None:
            raise invalid("speedtest_expected_invalid")
        return v


class SitePublicIpUpdate(BaseModel):
    """Lightweight payload for `PUT /api/sites/{id}/public-ip`. Used by
    scheduled probes (cron / k8s CronJob) that only need to track IP
    changes — no speedtest history involved."""
    public_ip: Annotated[str, schema_doc.IPV4_TRIMMED]


# =====================================================================
# WIFI
# =====================================================================

def validate_wifi_password_security(
    password: Optional[str], security: Optional[str]
) -> None:
    """A Wifi's password and security type go together.

    A PSK with no encryption scheme is contradictory (and leaves the join
    QR code guessing a `T:` value), and a pre-shared-key scheme with no
    passphrase describes an encrypted network nobody can join from what we
    store. An Enterprise scheme (802.1X, #518) is the other way round: every
    user brings their own credentials, so there is no password to store.
    So three shapes are accepted: a PSK scheme + its password, an
    Enterprise scheme alone, or neither (an open network).

    Raises ValueError — the callers are a pydantic validator (422) and the
    PUT route, which checks the MERGED row: `WifiUpdate` is partial and
    cannot see what the stored row already holds.
    """
    has_password = bool(password)
    if security in ENTERPRISE_SECURITY:
        if has_password:
            raise invalid("wifi_password_enterprise")
        return
    if has_password and not security:
        raise invalid("wifi_security_required", allowed=sorted(PSK_SECURITY))
    if security and not has_password:
        raise invalid("wifi_password_required")


# ---- End-to-end encrypted Wi-Fi passwords (#351) ---------------------
#
# A scope (personal or a workspace) may hold a "vault": the parameters the
# browser derives a key from (Argon2id over a passphrase the server never
# sees) plus a verifier — a known constant encrypted with that key. While a
# scope has one, EVERY Wi-Fi password in it is an AES-GCM envelope made in
# the browser; while it has none, none is. The server only checks shapes: it
# can neither decrypt nor tell a right passphrase from a wrong one.
WIFI_SECRET_PREFIX = "ipmzv1:"
# ipmzv1:<base64url 12-byte IV>:<base64url ciphertext + 16-byte GCM tag>
_WIFI_SECRET_RE = re.compile(r"^ipmzv1:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{22,}$")
WIFI_VAULT_KDF = "argon2id"


def is_wifi_secret(value: Optional[str]) -> bool:
    """True when `value` claims to be an encrypted envelope (its prefix)."""
    return bool(value) and value.startswith(WIFI_SECRET_PREFIX)


def _check_wifi_password(v: Optional[str]) -> Optional[str]:
    """A plaintext password is at most PASSWORD_MAX chars; an envelope must
    be well formed and fit the column."""
    if v is None:
        return v
    if is_wifi_secret(v):
        if len(v) > WIFI_PASSWORD_STORED_MAX or not _WIFI_SECRET_RE.match(v):
            raise invalid("wifi_secret_invalid")
        return v
    if len(v) > PASSWORD_MAX:
        raise invalid("wifi_password_too_long", max_chars=PASSWORD_MAX)
    return v


_WIFI_SECRET_DOC = SchemaDoc(
    pattern=_WIFI_SECRET_RE.pattern, maxLength=WIFI_PASSWORD_STORED_MAX,
    description="An encrypted envelope, `ipmzv1:<IV>:<ciphertext>` (base64url), made in the browser.",
)


class WifiVaultParams(BaseModel):
    """What a scope's browsers need to derive the key and check it. Bounded
    so a stored vault can't make a client spin (or a weak one be planted by
    a careless script)."""
    kdf: Annotated[str, enum_of([WIFI_VAULT_KDF])] = WIFI_VAULT_KDF
    memory_kib: int = PydanticField(ge=19456, le=1048576)
    iterations: int = PydanticField(ge=1, le=10)
    parallelism: int = PydanticField(ge=1, le=4)
    salt: str = PydanticField(pattern=r"^[A-Za-z0-9_-]{22,88}$")
    verifier: Annotated[str, _WIFI_SECRET_DOC]

    @field_validator("kdf")
    @classmethod
    def _validate_kdf(cls, v: str) -> str:
        if v != WIFI_VAULT_KDF:
            raise invalid("wifi_vault_kdf_invalid", allowed=[WIFI_VAULT_KDF])
        return v

    @field_validator("verifier")
    @classmethod
    def _validate_verifier(cls, v: str) -> str:
        if not is_wifi_secret(v):
            raise invalid("wifi_secret_invalid")
        return _check_wifi_password(v)


# `_check_wifi_band`: one band or several, comma-separated, spaces allowed.
# (Dots escaped by hand: `re.escape` also escapes spaces, which an ECMA-262
# regex in unicode mode refuses.)
_BAND = "(" + "|".join(b.replace(".", r"\.") for b in sorted(ALLOWED_BANDS)) + ")"
WIFI_BAND_PATTERN = rf"^\s*{_BAND}\s*(,\s*{_BAND}\s*)*$"


def _check_ssid(v):
    if len(v.encode("utf-8")) > 32:
        raise invalid("ssid_too_long")
    return v


def _check_wifi_band(v):
    for band in (b.strip() for b in v.split(",")):
        if band not in ALLOWED_BANDS:
            raise invalid("wifi_band_invalid", allowed=sorted(ALLOWED_BANDS))
    return v


Ssid = Annotated[str, AfterValidator(_check_ssid), SchemaDoc(description="At most 32 bytes of UTF-8.")]
WifiBand = Annotated[
    str, AfterValidator(_check_wifi_band),
    SchemaDoc(pattern=WIFI_BAND_PATTERN, description="One band or several, comma-separated: `2.4 Ghz, 5 Ghz`."),
]
WifiPassword = Annotated[
    str, AfterValidator(_check_wifi_password),
    SchemaDoc(description=(
        f"The password, at most {PASSWORD_MAX} characters — or, when the scope has a Wi-Fi vault, its "
        "encrypted envelope (`ipmzv1:…`, see `/api/wifi-vault`): with a vault every password is one, "
        "without one none is."
    )),
]
WifiSecurity = Annotated[str, _one_of(ALLOWED_SECURITY, "wifi_security_invalid")]


class WifiBase(SQLModel):
    ssid: Ssid = Field(max_length=SSID_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    password: Optional[WifiPassword] = Field(default=None, max_length=WIFI_PASSWORD_STORED_MAX)
    band: Optional[WifiBand] = Field(default=None, max_length=BAND_MAX)
    security: Optional[WifiSecurity] = Field(default=None, max_length=SECURITY_MAX)

    @model_validator(mode="after")
    def _validate_password_security_coherence(self):
        validate_wifi_password_security(self.password, self.security)
        return self


class Wifi(WifiBase, table=True):
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Audit link to the tenant service-account token that created this row,
    # if any. NULL for rows created by a real user. SET NULL on token delete
    # so the row survives, just loses the provenance pointer.
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class WifiCreate(WifiBase):
    pass


class WifiRead(WifiBase):
    id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class WifiUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"ssid"})
    ssid: Optional[Ssid] = Field(default=None, max_length=SSID_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    password: Optional[WifiPassword] = Field(default=None, max_length=WIFI_PASSWORD_STORED_MAX)
    band: Optional[WifiBand] = Field(default=None, max_length=BAND_MAX)
    security: Optional[WifiSecurity] = Field(default=None, max_length=SECURITY_MAX)


# =====================================================================
# NETWORK
# =====================================================================

# A network's kind (#343), a CLOSED set: validation branches on it. A `site`
# network lives at a Site; a `mesh` network is an overlay's range, has no
# site, gateway, DHCP, VLAN or Wi-Fi, and is exempt from subnet uniqueness.
NETWORK_KIND_SITE = "site"
NETWORK_KIND_MESH = "mesh"
NETWORK_KINDS = (NETWORK_KIND_SITE, NETWORK_KIND_MESH)


def _check_dhcp_dns(v):
    out = []
    for x in v:
        try:
            out.append(_normalize_ip(x))
        except ValueError:
            raise invalid("dhcp_dns_invalid", value=repr(x))
    return out


DhcpDns = Annotated[List[Annotated[str, schema_doc.IP_ANY]], AfterValidator(_check_dhcp_dns)]
Ipv4Subnet = Annotated[str, _normalized(_normalize_ipv4_subnet, "cidr_invalid"), schema_doc.IPV4_CIDR]
NetworkAddress = Annotated[str, _normalized(_normalize_ip, "ip_format_invalid"), schema_doc.IP_ANY]
# 4095 is reserved by 802.1Q and 4096 doesn't fit the 12-bit VID.
Vlan = Annotated[int, _within(1, 4094, "vlan_out_of_range")]


class NetworkBase(SQLModel):
    subnet: Ipv4Subnet = Field(max_length=SUBNET_MAX)
    # The server default mirrors the #343 migration, which adds the column
    # under existing rows.
    kind: Annotated[str, enum_of(NETWORK_KINDS)] = Field(
        default=NETWORK_KIND_SITE, max_length=8,
        sa_column_kwargs={"server_default": NETWORK_KIND_SITE},
    )
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    gateway: Optional[NetworkAddress] = Field(default=None, max_length=IP_MAX)
    dhcp_start: Optional[NetworkAddress] = Field(default=None, max_length=IP_MAX)
    dhcp_end: Optional[NetworkAddress] = Field(default=None, max_length=IP_MAX)
    dhcp_dns: Optional[DhcpDns] = None
    vlan: Optional[Vlan] = None
    # Generic external-ownership tag. Lets an external integration (e.g.
    # "omada") mirror this resource idempotently: it claims the rows it
    # created via (external_source, external_id) and never touches
    # manually-created rows (external_source IS NULL). Not part of name
    # uniqueness.
    external_source: Optional[str] = Field(
        default=None, max_length=32, index=True
    )
    external_id: Optional[str] = Field(default=None, max_length=128)

    @field_validator("kind")
    @classmethod
    def _validate_kind(cls, v: str) -> str:
        if v not in NETWORK_KINDS:
            raise invalid("network_kind_invalid", allowed=list(NETWORK_KINDS))
        return v

    @model_validator(mode="after")
    def _validate_coherence(self):
        assert_network_coherent(self.subnet, self.dhcp_start, self.dhcp_end, self.gateway)
        return self


class Network(NetworkBase, table=True):
    # Personal scope only gets a DB-enforced partial unique index. Tenant
    # subnet uniqueness is enforced in the router instead: a CIDR can't be
    # auto-renamed, so a hard tenant index could break the data migration on
    # legacy duplicate subnets. See networks.py and the convert-to-personal
    # subnet pre-scan in workspace.py.
    __table_args__ = (
        Index(
            "uq_network_personal_subnet", "user_id", "subnet",
            unique=True,
            # A mesh range is exempt (#343 M13): two meshes in one homelab
            # both default to 100.64.0.0/10.
            sqlite_where=text("tenant_id IS NULL AND kind = 'site'"),
            postgresql_where=text("tenant_id IS NULL AND kind = 'site'"),
        ),
        Index("ix_network_external", "external_source", "external_id"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # Override dhcp_dns to use a JSON column type for storage.
    dhcp_dns: Optional[DhcpDns] = Field(
        default=None, sa_column=Column("dhcp_dns", JSON, nullable=True)
    )
    # NULL only for a `mesh` network (#343), which belongs to no Site.
    site_id: Optional[UUID] = Field(
        default=None, foreign_key="site.id", index=True, ondelete="CASCADE"
    )
    wifi_id: Optional[UUID] = Field(
        default=None, foreign_key="wifi.id", index=True, ondelete="SET NULL"
    )
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Audit link to the tenant service-account token that created this row,
    # if any. NULL for rows created by a real user. SET NULL on token delete
    # so the row survives, just loses the provenance pointer.
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class NetworkCreate(NetworkBase):
    site_id: Optional[UUID] = None
    wifi_id: Optional[UUID] = None

    @model_validator(mode="after")
    def _validate_kind_fields(self):
        """#343 M1: a mesh network carries none of a site network's fields,
        and a site network needs its site."""
        if self.kind == NETWORK_KIND_MESH:
            if any(
                v is not None
                for v in (
                    self.site_id, self.gateway, self.dhcp_start, self.dhcp_end,
                    self.dhcp_dns, self.vlan, self.wifi_id,
                )
            ):
                raise invalid("mesh_network_fields")
        elif self.site_id is None:
            raise invalid("site_network_needs_site")
        return self


class NetworkRead(NetworkBase):
    id: UUID
    site_id: Optional[UUID] = None
    wifi_id: Optional[UUID] = None
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class NetworkUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"subnet"})
    subnet: Optional[Ipv4Subnet] = Field(default=None, max_length=SUBNET_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    gateway: Optional[NetworkAddress] = Field(default=None, max_length=IP_MAX)
    dhcp_start: Optional[NetworkAddress] = Field(default=None, max_length=IP_MAX)
    dhcp_end: Optional[NetworkAddress] = Field(default=None, max_length=IP_MAX)
    dhcp_dns: Optional[DhcpDns] = None
    vlan: Optional[Vlan] = None
    site_id: Optional[UUID] = None
    wifi_id: Optional[UUID] = None
    # External-ownership tag (see NetworkBase). exclude_unset semantics: omit
    # to leave untouched, send null to clear.
    external_source: Optional[str] = Field(default=None, max_length=32)
    external_id: Optional[str] = Field(default=None, max_length=128)


# =====================================================================
# INTERFACE
# =====================================================================

def _blank_name_to_none(v):
    """An interface name nobody typed is NULL, not "" (#201): many devices
    never expose one, and an empty string would pass for a recorded name."""
    if v is None or (isinstance(v, str) and not v.strip()):
        return None
    return v.strip()


def _ipv4_or_blank(v):
    if v is None or not v.strip():
        return None
    try:
        return _normalize_ipv4(v)
    except ValueError:
        raise invalid("ipv4_invalid")


InterfaceAddressing = Annotated[str, _one_of(ALLOWED_INTERFACE_ADDRESSING, "interface_addressing_invalid")]
Ipv4OrBlank = Annotated[Optional[str], AfterValidator(_ipv4_or_blank), schema_doc.IPV4.but(blank_ok=True)]
Mac = Annotated[str, AfterValidator(_normalize_mac), schema_doc.MAC]
OptionalName = Annotated[Optional[str], AfterValidator(_blank_name_to_none)]


class InterfaceBase(SQLModel):
    ip: Ipv4OrBlank = Field(default=None, max_length=IP_MAX)
    mac: Optional[Mac] = Field(default=None, max_length=MAC_MAX)
    # Optional (#201): a printer or a phone has no name we can know. Where an
    # unnamed interface is shown it is called by what IS recorded —
    # `routers/_iface_label.py` — never by an invented `eth0`.
    name: OptionalName = Field(default=None, max_length=NAME_MAX)
    tagged: bool = False
    # See ALLOWED_INTERFACE_ADDRESSING. The column default is `static` so the
    # migration can add it without touching a single existing row; the rows
    # that were IP-less are then backfilled to `none`, which is what they
    # always meant. Callers that omit it get it inferred from the IP.
    addressing: InterfaceAddressing = Field(
        default=INTERFACE_ADDRESSING_DEFAULT, max_length=8
    )


class Interface(InterfaceBase, table=True):
    __table_args__ = (
        UniqueConstraint("network_id", "ip", name="uq_interface_network_ip"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # Optional (#75-era change): an interface need not be on a network. Keep
    # ondelete=CASCADE — deleting a network still removes its interfaces, which
    # avoids ever leaving an ip-without-network row ("no network ⇒ no IP").
    network_id: Optional[UUID] = Field(
        default=None, foreign_key="network.id", index=True, ondelete="CASCADE"
    )
    host_id: UUID = Field(
        foreign_key="host.id", index=True, ondelete="CASCADE"
    )
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Audit link to the tenant service-account token that created this row,
    # if any. NULL for rows created by a real user. SET NULL on token delete
    # so the row survives, just loses the provenance pointer.
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    # Link-aggregation membership. NULL = not in a bond. Deleting the bond
    # SET NULLs this (the interface and its cabling survive, just ungrouped).
    bond_id: Optional[UUID] = Field(
        default=None, foreign_key="bond.id", index=True, ondelete="SET NULL"
    )
    # Position inside the bond (0 = first). Set together with bond_id by the
    # bonds router; NULL when not bonded. For active-backup the first member
    # is the primary and the rest are the failover order; for every mode it
    # also makes bond-to-bond cabling (/connect) pair members deterministically.
    bond_order: Optional[int] = Field(default=None)
    # Place among the host's interfaces (#199), 0 = first, set only by
    # PUT /api/hosts/{id}/interfaces/order. NULL = never placed: sorts after
    # every placed one, then by IP and name (`routers/_iface_order.py`).
    position: Optional[int] = Field(default=None)
    # Intra-host virtual stacking (Proxmox-style): the interface this one is
    # bridged to ON THE SAME HOST — e.g. vmbr0 → vlan69. Combined with a VM's
    # InterfaceBridge attachment this yields the full chain
    # device → vmbr0 → vlan69. NULL = not bridged. SET NULL on delete of the
    # target (the pointing interface survives). Same-host + no-cycle rules are
    # enforced in the router (a per-field validator can't see the other row).
    bridged_to_interface_id: Optional[UUID] = Field(
        default=None, foreign_key="interface.id", index=True, ondelete="SET NULL"
    )
    # The bond this interface IS the device of — `bond0` as seen by the OS,
    # the row that carries the bond's network + IP and can be a bridge
    # target (vmbr0 → bond0). Not to be confused with `bond_id` (the bond
    # this interface is a MEMBER of): a device row is never a member of any
    # bond (enforced in the bonds router). One device per bond (unique);
    # CASCADE so the device goes with its bond. Host bonds only — appliance
    # bonds group ports, which carry no IP. Managed by the bonds router;
    # direct DELETE of a device row is refused (remove the bond instead).
    represents_bond_id: Optional[UUID] = Field(
        default=None,
        foreign_key="bond.id",
        index=True,
        unique=True,
        ondelete="CASCADE",
    )
    # Wireless connection (#204), the alternative to a cable — never both:
    # the Wi-Fi this interface is on. The APs it joins are `InterfaceWifiAp`
    # rows (#363), none = through any AP broadcasting it on its network's
    # site. The interface's network must be one of the Wi-Fi's networks and
    # each AP must broadcast it — `validate_interface_wifi` in
    # routers/_iface_wifi.py. Deleting the Wi-Fi drops the connection (the
    # wifis router clears the APs with it); deleting an AP drops it from the
    # set, the last one leaving the client on "any AP".
    wifi_id: Optional[UUID] = Field(
        default=None, foreign_key="wifi.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class InterfaceCreate(InterfaceBase):
    network_id: Optional[UUID] = None
    host_id: UUID
    wifi_id: Optional[UUID] = None
    # The APs it joins (#363); empty = any AP broadcasting the Wi-Fi.
    wifi_ap_ids: List[UUID] = Field(default_factory=list, max_length=64)
    # Before #363: the one AP it was pinned to. Still accepted, as [id].
    wifi_ap_id: Optional[UUID] = None

    @model_validator(mode="after")
    def _legacy_ap(self):
        if "wifi_ap_id" in self.model_fields_set and "wifi_ap_ids" not in self.model_fields_set:
            self.wifi_ap_ids = [self.wifi_ap_id] if self.wifi_ap_id is not None else []
        return self

    @model_validator(mode="after")
    def _ip_requires_network(self):
        # An IP only makes sense inside a network (there's nothing to validate
        # or de-duplicate against otherwise). #67 already allows network + no-ip.
        if self.ip is not None and self.network_id is None:
            raise invalid("ip_requires_network")
        return self

    @model_validator(mode="after")
    def _infer_addressing(self):
        """A caller that says nothing about addressing gets it read off the
        payload: an IP means `static`, no IP means `none`. Keeps every client
        written before this field — the integrations included — producing rows
        that mean what they always meant. `dhcp` is only ever explicit."""
        if "addressing" not in self.model_fields_set:
            self.addressing = "static" if self.ip is not None else "none"
        return self


class InterfaceRead(InterfaceBase):
    id: UUID
    ip: Ipv4OrBlank = None
    network_id: Optional[UUID] = None
    host_id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    bond_id: Optional[UUID] = None
    bridged_to_interface_id: Optional[UUID] = None
    represents_bond_id: Optional[UUID] = None
    position: Optional[int] = None
    wifi_id: Optional[UUID] = None
    # The APs it joins (#363); empty = any AP broadcasting it.
    wifi_ap_ids: List[UUID] = []
    created_at: datetime
    updated_at: datetime


class HostInterfaceOrder(BaseModel):
    """PUT /api/hosts/{id}/interfaces/order (#199): every interface of the
    host, first to last — bond device rows included."""
    interface_ids: List[UUID] = Field(max_length=1024)


class InterfaceUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"tagged", "addressing", "host_id"})
    ip: Ipv4OrBlank = Field(default=None, max_length=IP_MAX)
    mac: Optional[Mac] = Field(default=None, max_length=MAC_MAX)
    name: OptionalName = Field(default=None, max_length=NAME_MAX)
    tagged: Optional[bool] = None
    addressing: Optional[InterfaceAddressing] = Field(default=None, max_length=8)
    network_id: Optional[UUID] = None
    host_id: Optional[UUID] = None
    # Intra-host bridge pointer. exclude_unset semantics: omit to leave
    # untouched, send null to detach.
    bridged_to_interface_id: Optional[UUID] = None
    # Wireless connection (#204): same semantics, null disconnects (and
    # drops the APs with it).
    wifi_id: Optional[UUID] = None
    # Replaces the set of APs it joins (#363), [] = any AP; omitted keeps it.
    wifi_ap_ids: Optional[List[UUID]] = Field(default=None, max_length=64)
    # Before #363: one AP, or null for any. Still accepted, as [id] / [].
    wifi_ap_id: Optional[UUID] = None

    @model_validator(mode="after")
    def _legacy_ap(self):
        if "wifi_ap_id" in self.model_fields_set and "wifi_ap_ids" not in self.model_fields_set:
            self.wifi_ap_ids = [self.wifi_ap_id] if self.wifi_ap_id is not None else []
            self.model_fields_set.add("wifi_ap_ids")
        return self


# =====================================================================
# VIP — virtual / floating IP. Always exactly one IP, bound to a network.
# Use cases: keepalived / VRRP, kube-vip / MetalLB, HAProxy with floating
# IP, Proxmox HA cluster endpoint, anycast services, etc.
# =====================================================================

Ipv4 = Annotated[str, _normalized(_normalize_ipv4, "ipv4_invalid"), schema_doc.IPV4]


class VipBase(SQLModel):
    hostname: str = Field(max_length=HOSTNAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    ip: Ipv4 = Field(max_length=IP_MAX)
    mac: Optional[Mac] = Field(default=None, max_length=MAC_MAX)
    # Optional logical grouping. When the cluster is deleted, the FK is
    # set to NULL — the VIP itself survives.
    cluster_id: Optional[UUID] = Field(
        default=None,
        foreign_key="cluster.id",
        index=True,
        ondelete="SET NULL",
    )


class Vip(VipBase, table=True):
    __table_args__ = (
        Index(
            "uq_vip_personal_hostname", "user_id", "hostname",
            unique=True, sqlite_where=text("tenant_id IS NULL"),
            postgresql_where=text("tenant_id IS NULL"),
        ),
        Index(
            "uq_vip_tenant_hostname", "tenant_id", "hostname",
            unique=True, sqlite_where=text("tenant_id IS NOT NULL"),
            postgresql_where=text("tenant_id IS NOT NULL"),
        ),
        UniqueConstraint("network_id", "ip", name="uq_vip_network_ip"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    network_id: UUID = Field(
        foreign_key="network.id", index=True, ondelete="CASCADE"
    )
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Audit link to the tenant service-account token that created this row,
    # if any. NULL for rows created by a real user. SET NULL on token delete
    # so the row survives, just loses the provenance pointer.
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class VipCreate(VipBase):
    network_id: UUID


class VipRead(VipBase):
    id: UUID
    network_id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class VipUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"hostname", "ip", "network_id"})
    hostname: Optional[str] = Field(default=None, max_length=HOSTNAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    ip: Optional[Ipv4] = Field(default=None, max_length=IP_MAX)
    mac: Optional[Mac] = Field(default=None, max_length=MAC_MAX)
    network_id: Optional[UUID] = None
    # Send `null` to detach from any cluster; omit the field to leave it
    # untouched (Pydantic exclude_unset distinguishes the two).
    cluster_id: Optional[UUID] = None


# =====================================================================
# HOST
# =====================================================================

HostKind = Annotated[str, _one_of(ALLOWED_HOST_KINDS, "host_kind_invalid")]
def _check_host_role(v: Optional[str]) -> Optional[str]:
    if v is not None and v not in ALLOWED_HOST_ROLES:
        raise invalid("host_role_invalid", allowed=list(HOST_ROLES))
    return v


HostRole = Annotated[str, AfterValidator(_check_host_role), enum_of(HOST_ROLES)]


class HostBase(SQLModel):
    hostname: str = Field(max_length=HOSTNAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    # `kind` replaces the old `virtual: bool`. Allowed values are documented
    # in ALLOWED_HOST_KINDS; the default is "physical" so importing legacy
    # data that omits the field keeps working.
    kind: HostKind = Field(default=HOST_KIND_DEFAULT, max_length=10)
    # See HOST_ROLES. NULL = not set.
    role: Optional[HostRole] = Field(default=None, max_length=16)
    # Optional logical grouping. When the cluster is deleted, the FK is
    # set to NULL — the host itself survives.
    cluster_id: Optional[UUID] = Field(
        default=None,
        foreign_key="cluster.id",
        index=True,
        ondelete="SET NULL",
    )
    # Hypervisor (parent host) for a VM. Independent from `cluster_id`:
    # in Proxmox HA setups a VM belongs to a cluster AND is currently
    # pinned/running on a specific node, so both can be set together.
    # Validated at the router level (only VMs can have a parent, and
    # the parent itself must be a physical host). When the parent is
    # deleted the FK is set to NULL — the VM survives.
    parent_host_id: Optional[UUID] = Field(
        default=None,
        foreign_key="host.id",
        index=True,
        ondelete="SET NULL",
    )
    # Generic external-ownership tag. Lets an external integration (e.g.
    # "omada") mirror this resource idempotently: it claims the rows it
    # created via (external_source, external_id) and never touches
    # manually-created rows (external_source IS NULL). Not part of name
    # uniqueness.
    external_source: Optional[str] = Field(
        default=None, max_length=32, index=True
    )
    external_id: Optional[str] = Field(default=None, max_length=128)


def _check_reservation_note(v):
    v = v.strip()
    if not v:
        raise invalid("reservation_note_required")
    return v


ReservationNote = Annotated[str, AfterValidator(_check_reservation_note)]


# An address kept for later (#246): one IP on one network, with a note.
# Used space everywhere an owner's address is (next-ip, usage, the address
# map), and CONSUMED by the interface / VIP / appliance that takes it — the
# row is deleted where that owner is validated, never left stale under it.
class IpReservationBase(SQLModel):
    ip: Ipv4 = Field(max_length=IP_MAX)
    note: ReservationNote = Field(min_length=1, max_length=255)


class IpReservation(IpReservationBase, table=True):
    __tablename__ = "ip_reservation"
    __table_args__ = (
        UniqueConstraint("network_id", "ip", name="uq_ip_reservation_network_ip"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    network_id: UUID = Field(
        foreign_key="network.id", index=True, ondelete="CASCADE"
    )
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class IpReservationCreate(IpReservationBase):
    network_id: UUID


class IpReservationRead(IpReservationBase):
    id: UUID
    network_id: UUID
    created_at: datetime
    updated_at: datetime


class IpReservationUpdate(SQLModel):
    note: ReservationNote = Field(min_length=1, max_length=255)


class Host(HostBase, table=True):
    __table_args__ = (
        Index(
            "uq_host_personal_hostname", "user_id", "hostname",
            unique=True, sqlite_where=text("tenant_id IS NULL"),
            postgresql_where=text("tenant_id IS NULL"),
        ),
        Index(
            "uq_host_tenant_hostname", "tenant_id", "hostname",
            unique=True, sqlite_where=text("tenant_id IS NOT NULL"),
            postgresql_where=text("tenant_id IS NOT NULL"),
        ),
        Index("ix_host_external", "external_source", "external_id"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Audit link to the tenant service-account token that created this row,
    # if any. NULL for rows created by a real user. SET NULL on token delete
    # so the row survives, just loses the provenance pointer.
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class HostLabel(SQLModel, table=True):
    """Many-to-many association between Host and Label."""
    __tablename__ = "host_label"
    host_id: UUID = Field(
        foreign_key="host.id", primary_key=True, index=True, ondelete="CASCADE"
    )
    label_id: UUID = Field(
        foreign_key="label.id", primary_key=True, index=True, ondelete="CASCADE"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class HostParent(SQLModel, table=True):
    """Eligible HA placement nodes for a VM. Contains the full candidate
    set INCLUDING the primary (host.parent_host_id designates which member
    is primary/current). Each row: the VM and one physical parent host."""
    __tablename__ = "host_parent"
    vm_host_id: UUID = Field(
        foreign_key="host.id", primary_key=True, index=True, ondelete="CASCADE"
    )
    parent_host_id: UUID = Field(
        foreign_key="host.id", primary_key=True, index=True, ondelete="CASCADE"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class HostCreate(HostBase):
    label_ids: List[UUID] = []
    # The full eligible HA placement set (including the primary). When omitted
    # but `parent_host_id` is set, the set defaults to [parent_host_id].
    parent_host_ids: List[UUID] = []


class HostRead(HostBase):
    id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    label_ids: List[UUID] = []
    parent_host_ids: List[UUID] = []
    created_at: datetime
    updated_at: datetime


class HostUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"hostname", "kind"})
    hostname: Optional[str] = Field(default=None, max_length=HOSTNAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    kind: Optional[HostKind] = Field(default=None, max_length=10)
    # exclude_unset semantics: omit to leave untouched, send null to clear.
    role: Optional[HostRole] = Field(default=None, max_length=16)
    label_ids: Optional[List[UUID]] = None
    # Send `null` to detach from any cluster; omit the field to leave it
    # untouched (Pydantic exclude_unset distinguishes the two).
    cluster_id: Optional[UUID] = None
    # Same exclude_unset semantics for the hypervisor pointer.
    parent_host_id: Optional[UUID] = None
    # The eligible HA placement set. None = leave untouched; [] = clear.
    parent_host_ids: Optional[List[UUID]] = None
    # External-ownership tag (see HostBase). exclude_unset semantics: omit to
    # leave untouched, send null to clear.
    external_source: Optional[str] = Field(default=None, max_length=32)
    external_id: Optional[str] = Field(default=None, max_length=128)


# =====================================================================
# LABEL
# =====================================================================

class LabelBase(SQLModel):
    name: str = Field(max_length=NAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)


class Label(LabelBase, table=True):
    __table_args__ = (
        Index(
            "uq_label_personal_name", "user_id", "name",
            unique=True, sqlite_where=text("tenant_id IS NULL"),
            postgresql_where=text("tenant_id IS NULL"),
        ),
        Index(
            "uq_label_tenant_name", "tenant_id", "name",
            unique=True, sqlite_where=text("tenant_id IS NOT NULL"),
            postgresql_where=text("tenant_id IS NOT NULL"),
        ),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Audit link to the tenant service-account token that created this row,
    # if any. NULL for rows created by a real user. SET NULL on token delete
    # so the row survives, just loses the provenance pointer.
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class LabelCreate(LabelBase):
    pass


class LabelRead(LabelBase):
    id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class LabelUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"name"})
    name: Optional[str] = Field(default=None, max_length=NAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)


# =====================================================================
# CLUSTER — a logical grouping of Hosts and/or Vips. Not tied to a Site
# or Network: a cluster's members can span any topology (e.g. a Proxmox
# HA cluster whose nodes live in different sites).
#
# Relationship is 1:N — a Host or Vip belongs to AT MOST ONE Cluster.
# Deleting the Cluster sets the member's `cluster_id` to NULL (it does
# NOT delete the host/vip).
# =====================================================================

class ClusterBase(SQLModel):
    name: str = Field(max_length=NAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)


class Cluster(ClusterBase, table=True):
    __table_args__ = (
        Index(
            "uq_cluster_personal_name", "user_id", "name",
            unique=True, sqlite_where=text("tenant_id IS NULL"),
            postgresql_where=text("tenant_id IS NULL"),
        ),
        Index(
            "uq_cluster_tenant_name", "tenant_id", "name",
            unique=True, sqlite_where=text("tenant_id IS NOT NULL"),
            postgresql_where=text("tenant_id IS NOT NULL"),
        ),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Audit link to the tenant service-account token that created this row,
    # if any. NULL for rows created by a real user. SET NULL on token delete
    # so the row survives, just loses the provenance pointer.
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class ClusterCreate(ClusterBase):
    # Optional initial membership — if provided, these hosts/vips have
    # their `cluster_id` set to the new cluster's id right after creation.
    host_ids: Optional[List[UUID]] = None
    vip_ids: Optional[List[UUID]] = None


class ClusterRead(ClusterBase):
    id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class ClusterUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"name"})
    name: Optional[str] = Field(default=None, max_length=NAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    # Member sync — semantics:
    #   None  → don't touch host/vip memberships
    #   []    → clear all current members
    #   [...] → REPLACE membership (entities in list join, entities currently
    #           in the cluster but not in the list are detached)
    host_ids: Optional[List[UUID]] = None
    vip_ids: Optional[List[UUID]] = None


# =====================================================================
# SITE-TO-SITE VPN — a symmetric tunnel between two sites.
#
# One record per tunnel. Both endpoints live in the same row so the
# relationship is intrinsically bidirectional and impossible to render
# inconsistently from either side:
#
#   site_a_id / ip_a → the "A side" of the tunnel
#   site_b_id / ip_b → the "B side" of the tunnel
#
# `ip_a` and `ip_b` accept any IP (public for IPSec setups, private for
# WireGuard over a transit, etc.) or a hostname / FQDN (DDNS).
# Constraint: site_a_id != site_b_id (no loop-on-self).
# Duplicates are allowed — multiple redundant tunnels between the same
# two sites are a real use-case.
# =====================================================================

VpnEndpoint = Annotated[str, AfterValidator(_normalize_vpn_endpoint), schema_doc.VPN_ENDPOINT]


class SiteVpnBase(SQLModel):
    # We reuse NAME_MAX (120) because endpoints may be FQDNs longer than
    # an IPv4 string.
    ip_a: VpnEndpoint = Field(max_length=NAME_MAX)
    ip_b: VpnEndpoint = Field(max_length=NAME_MAX)


class SiteVpn(SiteVpnBase, table=True):
    __tablename__ = "site_vpn"
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    site_a_id: UUID = Field(
        foreign_key="site.id", index=True, ondelete="CASCADE"
    )
    site_b_id: UUID = Field(
        foreign_key="site.id", index=True, ondelete="CASCADE"
    )
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Audit link to the tenant service-account token that created this row,
    # if any. NULL for rows created by a real user. SET NULL on token delete
    # so the row survives, just loses the provenance pointer.
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class SiteVpnCreate(SiteVpnBase):
    site_a_id: UUID
    site_b_id: UUID

    @model_validator(mode="after")
    def _check_distinct(self):
        if self.site_a_id == self.site_b_id:
            raise invalid("vpn_same_site")
        return self


class SiteVpnRead(SiteVpnBase):
    id: UUID
    site_a_id: UUID
    site_b_id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class SiteVpnUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"site_a_id", "site_b_id", "ip_a", "ip_b"})
    site_a_id: Optional[UUID] = None
    site_b_id: Optional[UUID] = None
    ip_a: Optional[VpnEndpoint] = Field(default=None, max_length=NAME_MAX)
    ip_b: Optional[VpnEndpoint] = Field(default=None, max_length=NAME_MAX)

    @model_validator(mode="after")
    def _check_distinct(self):
        # Only enforce when both endpoints are present in the same
        # update — partial updates that touch only one side stay
        # legal.
        if (
            self.site_a_id is not None
            and self.site_b_id is not None
            and self.site_a_id == self.site_b_id
        ):
            raise invalid("vpn_same_site")
        return self


# =====================================================================
# OVERLAY — a virtual network laid over the physical one (WireGuard,
# Tailscale, NetBird, ZeroTier, an IPsec hub-and-spoke, an SD-WAN...).
#
# Deliberately provider-agnostic: `provider` is a free string and NOTHING
# in the backend branches on it. An overlay records three things — the
# overlay itself, the nodes in it (members), and which nodes advertise
# which subnets for which Site (routes). Everything derived from those
# (redundancy state, subnet containment, site-to-site edges) is computed
# at read time in routers/topology.py and never stored.
#
# Design: docs/superpowers/specs/2026-09-08-overlay-model-design.md
# =====================================================================

def _ipv4_subnet_or_blank(v):
    if v is None or not v.strip():
        return None
    try:
        return _normalize_ipv4_subnet(v)
    except ValueError:
        raise invalid("cidr_invalid")


Ipv4SubnetOrBlank = Annotated[Optional[str], AfterValidator(_ipv4_subnet_or_blank), schema_doc.IPV4_CIDR.but(blank_ok=True)]
OverlayTopology = Annotated[str, _one_of(ALLOWED_OVERLAY_TOPOLOGIES, "overlay_topology_invalid")]


class OverlayBase(SQLModel):
    name: str = Field(max_length=NAME_MAX)
    # Free string by design (D8). An allowlist here would have to be
    # extended in core for every new technology — exactly the coupling
    # this model exists to avoid.
    provider: str = Field(max_length=32)
    # CLOSED set, unlike `provider`: topology.py branches on it.
    topology: OverlayTopology = Field(default=OVERLAY_TOPOLOGY_DEFAULT, max_length=16)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    # The mesh's address range (#343 M11). Sent on create / update, it makes
    # (or moves) the overlay's site-less `mesh` Network, and it always
    # mirrors that network's subnet (`ensure_mesh_network`); NULL = a mesh
    # with no range yet, whose addresses live on `OverlayMember.overlay_ip`.
    subnet: Ipv4SubnetOrBlank = Field(default=None, max_length=SUBNET_MAX)
    external_source: Optional[str] = Field(
        default=None, max_length=32, index=True
    )
    external_id: Optional[str] = Field(default=None, max_length=128)


class Overlay(OverlayBase, table=True):
    __table_args__ = (
        Index(
            "uq_overlay_personal_name", "user_id", "name",
            unique=True, sqlite_where=text("tenant_id IS NULL"),
            postgresql_where=text("tenant_id IS NULL"),
        ),
        Index(
            "uq_overlay_tenant_name", "tenant_id", "name",
            unique=True, sqlite_where=text("tenant_id IS NOT NULL"),
            postgresql_where=text("tenant_id IS NOT NULL"),
        ),
        Index("ix_overlay_external", "external_source", "external_id"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # The Network carrying member addresses: the `mesh` Network this overlay
    # owns (#343 M2 — made from `subnet`, deleted with the overlay), or a
    # legacy link to a site network the migration couldn't convert (M12),
    # which only the link leaves with. SET NULL: deleting that Network must
    # not take the overlay with it. Either way `site_excluded_network_ids`
    # keeps it out of a host's Site derivation.
    network_id: Optional[UUID] = Field(
        default=None, foreign_key="network.id", index=True, ondelete="SET NULL"
    )
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class OverlayCreate(OverlayBase):
    network_id: Optional[UUID] = None


class OverlayRead(OverlayBase):
    id: UUID
    network_id: Optional[UUID] = None
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class OverlayUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"name", "provider", "topology"})
    name: Optional[str] = Field(default=None, max_length=NAME_MAX)
    provider: Optional[str] = Field(default=None, max_length=32)
    topology: Optional[OverlayTopology] = Field(default=None, max_length=16)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    subnet: Ipv4SubnetOrBlank = Field(default=None, max_length=SUBNET_MAX)
    network_id: Optional[UUID] = None
    external_source: Optional[str] = Field(default=None, max_length=32)
    external_id: Optional[str] = Field(default=None, max_length=128)


OverlayMemberKind = Annotated[str, _one_of(ALLOWED_OVERLAY_MEMBER_KINDS, "overlay_member_kind_invalid")]


class OverlayMemberBase(SQLModel):
    name: str = Field(max_length=NAME_MAX)
    kind: OverlayMemberKind = Field(default=OVERLAY_MEMBER_KIND_DEFAULT, max_length=16)
    # The node's address IN the overlay, for a member with no interface to
    # hold it. On an overlay with no Network, any member's (informational:
    # never unique-checked, never feeds next-ip). On an overlay that owns a
    # Network, only a HOSTLESS member's — an appliance or a roaming device
    # (#401) — and then it is an address of that network like any other:
    # inside it, unique against interfaces, VIPs and the other members, and
    # taken by next-ip. A member with a Host keeps it on its Interface there
    # (enforced in routers/overlays.py), so the two never drift.
    overlay_ip: Ipv4OrBlank = Field(default=None, max_length=IP_MAX)
    is_router: bool = False
    connected: bool = False
    last_seen: Optional[LastSeen] = Field(default=None, sa_type=UtcDateTime)
    client_version: Optional[str] = Field(default=None, max_length=32)
    external_source: Optional[str] = Field(
        default=None, max_length=32, index=True
    )
    external_id: Optional[str] = Field(default=None, max_length=128)


class OverlayMember(OverlayMemberBase, table=True):
    __tablename__ = "overlay_member"
    __table_args__ = (
        # PARTIAL: a Host joins a given overlay once, while any number of
        # hostless members (personal devices) coexist in it.
        Index(
            "uq_overlay_member_host", "overlay_id", "host_id",
            unique=True, sqlite_where=text("host_id IS NOT NULL"),
            postgresql_where=text("host_id IS NOT NULL"),
        ),
        # Same for an appliance (#401): a router joins a given overlay once.
        Index(
            "uq_overlay_member_appliance", "overlay_id", "appliance_id",
            unique=True, sqlite_where=text("appliance_id IS NOT NULL"),
            postgresql_where=text("appliance_id IS NOT NULL"),
        ),
        Index("ix_overlay_member_external", "external_source", "external_id"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    overlay_id: UUID = Field(
        foreign_key="overlay.id", index=True, ondelete="CASCADE"
    )
    # NULLABLE: a laptop or phone is a node in the overlay without being
    # infrastructure. A member WITH a host inherits its Site.
    host_id: Optional[UUID] = Field(
        default=None, foreign_key="host.id", index=True, ondelete="CASCADE"
    )
    # OR an appliance (#401): the router that runs the VPN server, e.g. a
    # WireGuard hub on the edge router. Never both (routers/overlays.py); an
    # appliance member sits at the appliance's Site and keeps its address in
    # `overlay_ip`, since an appliance has no Interface rows.
    appliance_id: Optional[UUID] = Field(
        default=None, foreign_key="network_appliance.id", index=True, ondelete="CASCADE"
    )
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class OverlayMemberCreate(OverlayMemberBase):
    host_id: Optional[UUID] = None
    appliance_id: Optional[UUID] = None


class OverlayMemberRead(OverlayMemberBase):
    id: UUID
    overlay_id: UUID
    host_id: Optional[UUID] = None
    appliance_id: Optional[UUID] = None
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class OverlayMemberUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"name", "kind", "is_router", "connected"})
    name: Optional[str] = Field(default=None, max_length=NAME_MAX)
    kind: Optional[OverlayMemberKind] = Field(default=None, max_length=16)
    host_id: Optional[UUID] = None
    appliance_id: Optional[UUID] = None
    overlay_ip: Ipv4OrBlank = Field(default=None, max_length=IP_MAX)
    is_router: Optional[bool] = None
    connected: Optional[bool] = None
    last_seen: Optional[LastSeen] = None
    client_version: Optional[str] = Field(default=None, max_length=32)
    external_source: Optional[str] = Field(default=None, max_length=32)
    external_id: Optional[str] = Field(default=None, max_length=128)


RouteMetric = Annotated[int, _within(1, 9999, "route_metric_out_of_range")]


class OverlayRouteBase(SQLModel):
    # The advertised CIDR. Usually a SITE SUPERNET (10.10.0.0/16) that
    # contains several IPMaze Networks rather than equalling one — which is
    # why this is a string and `network_id` is optional.
    subnet: Ipv4Subnet = Field(max_length=SUBNET_MAX)
    # What the route exposes (#343 M4), e.g. "k3s api". A resource with two
    # addresses is two rows with the same name.
    name: OptionalName = Field(default=None, max_length=NAME_MAX)
    metric: RouteMetric = Field(default=9999)
    masquerade: bool = True
    enabled: bool = True
    external_source: Optional[str] = Field(
        default=None, max_length=32, index=True
    )
    external_id: Optional[str] = Field(default=None, max_length=128)


class OverlayRoute(OverlayRouteBase, table=True):
    __tablename__ = "overlay_route"
    __table_args__ = (
        # One row per (subnet, advertising member). Several members
        # advertising the SAME subnet is not a conflict — it is redundancy,
        # and the set of such rows is what topology.py collapses into one
        # edge with an up/degraded/down state.
        UniqueConstraint(
            "overlay_id", "subnet", "router_member_id",
            name="uq_overlay_route",
        ),
        Index("ix_overlay_route_external", "external_source", "external_id"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    overlay_id: UUID = Field(
        foreign_key="overlay.id", index=True, ondelete="CASCADE"
    )
    # Where the advertised subnet physically lives. Required: it is what
    # makes the site-to-site view possible. Resolving a control plane's
    # location label to this UUID is the integration's job, never core's.
    site_id: UUID = Field(
        foreign_key="site.id", index=True, ondelete="CASCADE"
    )
    # Set ONLY when an in-scope Network at `site_id` has exactly this CIDR.
    # A supernet leaves it NULL and is matched to real networks by
    # containment at read time.
    network_id: Optional[UUID] = Field(
        default=None, foreign_key="network.id", index=True, ondelete="SET NULL"
    )
    router_member_id: UUID = Field(
        foreign_key="overlay_member.id", index=True, ondelete="CASCADE"
    )
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class OverlayRouteCreate(OverlayRouteBase):
    site_id: UUID
    router_member_id: UUID
    network_id: Optional[UUID] = None


class OverlayRouteRead(OverlayRouteBase):
    id: UUID
    overlay_id: UUID
    site_id: UUID
    network_id: Optional[UUID] = None
    router_member_id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class OverlayRouteUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"subnet", "site_id", "router_member_id", "metric", "masquerade", "enabled"})
    subnet: Optional[Ipv4Subnet] = Field(default=None, max_length=SUBNET_MAX)
    name: OptionalName = Field(default=None, max_length=NAME_MAX)
    site_id: Optional[UUID] = None
    network_id: Optional[UUID] = None
    router_member_id: Optional[UUID] = None
    metric: Optional[RouteMetric] = None
    masquerade: Optional[bool] = None
    enabled: Optional[bool] = None
    external_source: Optional[str] = Field(default=None, max_length=32)
    external_id: Optional[str] = Field(default=None, max_length=128)


# =====================================================================
# NETWORK APPLIANCE — a router / switch / access point at a Site. Has a
# fixed set of physical ports; ports can be cabled to other appliance ports
# or to host interfaces (ApplianceLink). APs additionally broadcast Wifis.
#
# Scope/audit mirrors every other owned resource (personal vs tenant), and
# name uniqueness is per-scope via partial unique indexes (Phase 4 style).
# =====================================================================

# Front-panel drawing of an appliance (#panel layout). Blocks are RANGES of
# port numbers, never coordinates: adding, removing or re-syncing ports keeps
# the layout meaningful, and a port in no block is still drawn after the last
# one by the frontend — a layout can never hide a port.
ALLOWED_PANEL_ORDERS = {"columns", "columns_odd_bottom", "rows"}
ALLOWED_PANEL_ALIGNS = {"top", "middle", "bottom"}
PANEL_BLOCKS_MAX = 64


class PanelBlock(BaseModel):
    first: int = Field(ge=0, le=65535)
    last: int = Field(ge=0, le=65535)
    rows: int = Field(default=2, ge=1, le=2)
    # `columns`: 1 over 2, 3 over 4 (how most switches number);
    # `columns_odd_bottom`: 2 over 1, 4 over 3 (#193, odd ports on the lower
    # row); `rows`: 1..N on top, then the row below.
    order: Annotated[str, enum_of(ALLOWED_PANEL_ORDERS)] = "columns"
    # A one-row block in a two-row panel sits top, middle or bottom (a lone
    # MGMT port). Only for rows == 1.
    align: Optional[Annotated[str, enum_of(ALLOWED_PANEL_ALIGNS)]] = None
    gap_after: bool = True
    # Numbers inside first..last with no port (#511): the place stays empty
    # on the panel, so the ports around it don't move. The panel save
    # deletes the port at a hole (never a connected one, 409) and never
    # creates one there. Stored sorted, each once.
    holes: List[int] = Field(default_factory=list, max_length=1024)

    @model_validator(mode="after")
    def _check(self):
        if self.first > self.last:
            raise invalid("panel_block_reversed")
        self.holes = sorted(set(self.holes))
        for n in self.holes:
            if not self.first <= n <= self.last:
                raise invalid("panel_hole_outside_block", number=n, first=self.first, last=self.last)
        if len(self.holes) == self.last - self.first + 1:
            raise invalid("panel_block_all_holes", first=self.first, last=self.last)
        if self.order not in ALLOWED_PANEL_ORDERS:
            raise invalid("panel_order_invalid", allowed=sorted(ALLOWED_PANEL_ORDERS))
        if self.align is not None:
            if self.align not in ALLOWED_PANEL_ALIGNS:
                raise invalid("panel_align_invalid", allowed=sorted(ALLOWED_PANEL_ALIGNS))
            if self.rows != 1:
                raise invalid("panel_align_multi_row")
        return self


class PanelLayout(BaseModel):
    blocks: List[PanelBlock] = Field(min_length=1, max_length=PANEL_BLOCKS_MAX)

    @model_validator(mode="after")
    def _no_overlap(self):
        spans = sorted((b.first, b.last) for b in self.blocks)
        for (_, prev_last), (first, _) in zip(spans, spans[1:]):
            if first <= prev_last:
                raise invalid("panel_blocks_overlap")
        return self


# What a media runs at is a cross-field rule (`port_combination_invalid`, a
# 422): the schema can only say it, generated from the same table.
_MEDIA_SPEEDS_TEXT = "; ".join(
    f"{media}: {', '.join(speeds) or ('no speed (cellular, `wan` only)' if media in PORT_CELLULAR_MEDIA else 'no speed')}"
    for media, speeds in PORT_MEDIA_SPEEDS.items()
)
PortMedia = Annotated[
    str, _one_of(ALLOWED_PORT_MEDIA, "port_media_invalid"),
    SchemaDoc(description=f"The port's media. The speeds each one runs at — {_MEDIA_SPEEDS_TEXT}. PoE is RJ45 only."),
]
PortSpeed = Annotated[
    str, _one_of(ALLOWED_PORT_SPEEDS, "port_speed_invalid"),
    SchemaDoc(description="The port's speed; with a `media`, one that media runs at (see `media`)."),
]


class AppliancePortDefaults(BaseModel):
    """Defaults applied to every port auto-generated by `port_count` on
    appliance create. All optional; omitted fields fall back to the column
    defaults (speed/media NULL, poe False)."""
    speed: Optional[PortSpeed] = None
    media: Optional[PortMedia] = None
    poe: Optional[bool] = None

    @model_validator(mode="after")
    def _check_combination(self):
        # the ports a panel save creates are access ports
        error = port_combination_invalid(self.speed, self.media, self.poe, PORT_ROLE_DEFAULT)
        if error:
            raise error
        return self


class AppliancePortRangeDefaults(AppliancePortDefaults):
    """`AppliancePortDefaults` for the ports a panel save creates inside
    `first..last` (#192): one per block, so 24 copper ports and 4 cages come
    out of one save each with their own speed / media / PoE."""
    first: int = Field(ge=0, le=65535)
    last: int = Field(ge=0, le=65535)

    @model_validator(mode="after")
    def _check_range(self):
        if self.first > self.last:
            raise invalid("port_range_reversed")
        return self


ManagementIp = Annotated[str, _normalized(_normalize_ip, "ip_address_invalid"), schema_doc.IP_ANY]


class NetworkApplianceBase(SQLModel):
    kind: Annotated[str, enum_of(ALLOWED_APPLIANCE_KINDS)] = Field(max_length=10)
    name: str = Field(max_length=NAME_MAX)
    model: Optional[str] = Field(default=None, max_length=NAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    # Management endpoint. IP accepts v4 or v6 (reuses _normalize_ip), MAC is
    # canonicalised. `management_network_id` optionally ties the mgmt IP to a
    # network so the IP-collision check can run against it.
    management_ip: Optional[ManagementIp] = Field(default=None, max_length=IP_MAX)
    management_mac: Optional[Mac] = Field(default=None, max_length=MAC_MAX)
    management_network_id: Optional[UUID] = Field(
        default=None, foreign_key="network.id", index=True, ondelete="SET NULL"
    )
    # False = an unmanaged device (#529): no management interface at all, so
    # no management IP, MAC or network — `validate_unmanaged`, also checked
    # on the merged row on update and on import.
    managed: bool = Field(default=True, nullable=False, sa_column_kwargs={"server_default": "1"})
    # Generic external-ownership tag. Lets an external integration (e.g.
    # "omada") mirror this resource idempotently: it claims the rows it
    # created via (external_source, external_id) and never touches
    # manually-created rows (external_source IS NULL). Not part of name
    # uniqueness.
    external_source: Optional[str] = Field(
        default=None, max_length=32, index=True
    )
    external_id: Optional[str] = Field(default=None, max_length=128)

    @field_validator("kind")
    @classmethod
    def _validate_kind(cls, v):
        if v not in ALLOWED_APPLIANCE_KINDS:
            raise invalid("appliance_kind_invalid", allowed=sorted(ALLOWED_APPLIANCE_KINDS))
        return v

    @model_validator(mode="after")
    def _validate_unmanaged(self):
        validate_unmanaged(self.managed, self.management_ip, self.management_mac, self.management_network_id)
        return self


def validate_unmanaged(managed: bool, ip: Optional[str], mac: Optional[str], network_id: Optional[UUID]) -> None:
    """An unmanaged appliance (#529) has no management interface: nothing to
    address it by. Raises ValueError (a 422 in a validator, `from_value_error`
    in the update route, which checks the MERGED row)."""
    if not managed and (ip or mac or network_id):
        raise invalid("appliance_unmanaged_mgmt")


class NetworkAppliance(NetworkApplianceBase, table=True):
    __tablename__ = "network_appliance"
    __table_args__ = (
        Index(
            "uq_appliance_personal_name", "user_id", "name",
            unique=True, sqlite_where=text("tenant_id IS NULL"),
            postgresql_where=text("tenant_id IS NULL"),
        ),
        Index(
            "uq_appliance_tenant_name", "tenant_id", "name",
            unique=True, sqlite_where=text("tenant_id IS NOT NULL"),
            postgresql_where=text("tenant_id IS NOT NULL"),
        ),
        Index(
            "ix_network_appliance_external", "external_source", "external_id"
        ),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    # A PanelLayout as JSON; NULL = the default drawing.
    panel_layout: Optional[dict] = Field(
        default=None, sa_column=Column("panel_layout", JSON, nullable=True)
    )
    site_id: UUID = Field(
        foreign_key="site.id", index=True, ondelete="CASCADE"
    )
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


# ---- Appliance ports -------------------------------------------------

PortRole = Annotated[str, _one_of(ALLOWED_PORT_ROLES, "port_role_invalid")]


class AppliancePortBase(SQLModel):
    # 0 is the intrinsic AP uplink (see AP_UPLINK_PORT_NUMBER); the router
    # refuses to create it by hand.
    number: int = Field(
        ge=0, le=65535,
        description=(
            "The port's place on the front panel, left to right as the layout's blocks "
            "lay it out (0 = an access point's intrinsic uplink). Not the number printed "
            "on the device: see `printed_number`."
        ),
    )
    # #519: what the device prints next to the socket, apart from its place.
    # NULL = none (an SFP+ or a USB port a router doesn't count).
    printed_number: Optional[int] = Field(
        default=None, ge=0, le=65535,
        description=(
            "The number printed next to the socket on the device; null = none. Unique per "
            "appliance among numbered ports. Not the place: see `number`. Omitted on create, "
            "it is `number` when no other port of the appliance prints it, else none."
        ),
    )
    label: Optional[str] = Field(default=None, max_length=NAME_MAX)
    speed: Optional[PortSpeed] = Field(default=None, max_length=10)
    media: Optional[PortMedia] = Field(default=None, max_length=10)
    poe: bool = False
    role: PortRole = Field(default=PORT_ROLE_DEFAULT, max_length=10)


class AppliancePort(AppliancePortBase, table=True):
    __tablename__ = "appliance_port"
    __table_args__ = (
        UniqueConstraint(
            "appliance_id", "number", name="uq_port_appliance_number"
        ),
        # NULLs never collide (SQLite and PostgreSQL alike): only numbered
        # ports are unique (#519).
        UniqueConstraint(
            "appliance_id", "printed_number", name="uq_port_appliance_printed_number"
        ),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    appliance_id: UUID = Field(
        foreign_key="network_appliance.id", index=True, ondelete="CASCADE"
    )
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    # Link-aggregation membership. NULL = not in a bond. Deleting the bond
    # SET NULLs this (the port and its cabling survive, just ungrouped).
    bond_id: Optional[UUID] = Field(
        default=None, foreign_key="bond.id", index=True, ondelete="SET NULL"
    )
    # Position inside the bond (0 = first). Set together with bond_id by the
    # bonds router; NULL when not bonded. For active-backup the first member
    # is the primary and the rest are the failover order; for every mode it
    # also makes bond-to-bond cabling (/connect) pair members deterministically.
    bond_order: Optional[int] = Field(default=None)
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class AppliancePortCreate(AppliancePortBase):
    # Here and not on the base: AppliancePortRead shares it, and a row stored
    # before #295 (or imported) with an impossible combination must still read.
    @model_validator(mode="after")
    def _check_combination(self):
        error = port_combination_invalid(self.speed, self.media, self.poe, self.role)
        if error:
            raise error
        return self


class AppliancePortRead(AppliancePortBase):
    id: UUID
    appliance_id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    bond_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


class AppliancePortUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"number", "poe", "role"})
    # The create's bounds (#431): a number outside them was stored, and the
    # appliance could no longer be read (AppliancePortRead refused it).
    number: Optional[int] = Field(default=None, ge=0, le=65535)
    # Null = no printed number (#519). A `number` change without it carries
    # the printed number along while the two were equal.
    printed_number: Optional[int] = Field(default=None, ge=0, le=65535)
    label: Optional[str] = Field(default=None, max_length=NAME_MAX)
    speed: Optional[PortSpeed] = Field(default=None, max_length=10)
    media: Optional[PortMedia] = Field(default=None, max_length=10)
    poe: Optional[bool] = None
    role: Optional[PortRole] = Field(default=None, max_length=10)
    remove_uplink: Optional[bool] = Field(
        default=None,
        description="`true` removes the port's Internet line in the same save, so a port that has one can stop "
        "being WAN; without it that is a 409 `port_has_uplink`.",
    )


# ---- Bond (link aggregation / LAG) ----------------------------------
# Groups members that are EITHER appliance ports (of ONE appliance) OR host
# interfaces (of ONE host) — never a mix. Membership is a nullable bond_id FK
# on the member tables (AppliancePort / Interface); cabling stays per-member
# (ApplianceLink is unchanged). Deleting a bond SET NULLs the members' bond_id
# (ungroup), leaving the members and their links intact.

BondMode = Annotated[str, _one_of(ALLOWED_BOND_MODES, "bond_mode_invalid")]


class Bond(SQLModel, table=True):
    __tablename__ = "bond"
    __table_args__ = (
        # Name is unique per parent. The parent columns are nullable (exactly
        # one is set), and SQLite treats NULLs as distinct, so a bond on an
        # appliance doesn't collide with a host bond of the same name.
        UniqueConstraint("appliance_id", "name", name="uq_bond_appliance_name"),
        UniqueConstraint("host_id", "name", name="uq_bond_host_name"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    name: str = Field(max_length=NAME_MAX)
    mode: BondMode = Field(default=BOND_MODE_DEFAULT, max_length=16)
    # Exactly one parent (validated below). CASCADE: deleting the appliance
    # or host removes its bonds (the members go via their own cascade).
    appliance_id: Optional[UUID] = Field(
        default=None,
        foreign_key="network_appliance.id",
        index=True,
        ondelete="CASCADE",
    )
    host_id: Optional[UUID] = Field(
        default=None, foreign_key="host.id", index=True, ondelete="CASCADE"
    )
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)

    @model_validator(mode="after")
    def _check_parent(self):
        if (self.appliance_id is None) == (self.host_id is None):
            raise invalid("bond_parent_required")
        return self


class BondCreate(BaseModel):
    name: str = Field(min_length=1, max_length=NAME_MAX)
    mode: BondMode = BOND_MODE_DEFAULT
    appliance_id: Optional[UUID] = None
    host_id: Optional[UUID] = None
    # Initial members — appliance ports OR host interfaces, matching the
    # bond's parent. Validated/applied by the router.
    member_ids: List[UUID] = []
    # Host bonds only: network + IP of the bond's own device interface
    # (`Interface.represents_bond_id`). 422 on an appliance bond. Same
    # rules as an interface: an IP needs a network, must fall inside it
    # and be free (409 on collision).
    network_id: Optional[UUID] = None
    ip: Ipv4OrBlank = Field(default=None, max_length=IP_MAX)

    @model_validator(mode="after")
    def _check_parent(self):
        if (self.appliance_id is None) == (self.host_id is None):
            raise invalid("bond_parent_required")
        return self


class BondRead(BaseModel):
    id: UUID
    name: str
    mode: str
    appliance_id: Optional[UUID] = None
    host_id: Optional[UUID] = None
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    # Member ids (port or interface ids) in bond order, populated by the
    # router.
    member_ids: List[UUID] = []
    # Host bonds: the device interface (`bond0`) and, denormalised from it,
    # its network + IP. All None on appliance bonds (and on host bonds
    # created before the device row existed, until their next update).
    interface_id: Optional[UUID] = None
    network_id: Optional[UUID] = None
    ip: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class BondUpdate(RefusesNull, BaseModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"name", "mode"})
    name: Optional[str] = Field(default=None, min_length=1, max_length=NAME_MAX)
    mode: Optional[BondMode] = None
    # Replace semantics (like HostUpdate.label_ids): None = leave untouched,
    # [] = clear all members, [...] = set exactly these.
    member_ids: Optional[List[UUID]] = None
    # Host bonds only — see BondCreate. exclude_unset semantics: omit to
    # leave the device's network/IP untouched, send null to clear.
    network_id: Optional[UUID] = None
    ip: Ipv4OrBlank = Field(default=None, max_length=IP_MAX)


# ---- AP ↔ Wifi association (mirrors HostLabel) -----------------------

class InterfaceWifiAp(SQLModel, table=True):
    """An AP a wireless interface joins (#363): a Pi between two of a site's
    five APs records those two. No row = any AP broadcasting its Wi-Fi on its
    network's site. Each AP must broadcast the interface's Wi-Fi on that
    site — `validate_interface_wifi` (routers/_iface_wifi.py)."""
    __tablename__ = "interface_wifi_ap"
    interface_id: UUID = Field(
        foreign_key="interface.id", primary_key=True, index=True, ondelete="CASCADE"
    )
    appliance_id: UUID = Field(
        foreign_key="network_appliance.id", primary_key=True, index=True, ondelete="CASCADE"
    )


class ApplianceWifi(SQLModel, table=True):
    """Many-to-many between an (AP) appliance and the Wifis it broadcasts."""
    __tablename__ = "appliance_wifi"
    appliance_id: UUID = Field(
        foreign_key="network_appliance.id",
        primary_key=True,
        index=True,
        ondelete="CASCADE",
    )
    wifi_id: UUID = Field(
        foreign_key="wifi.id", primary_key=True, index=True, ondelete="CASCADE"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


# ---- Appliance links (cabling) --------------------------------------

class ApplianceLink(SQLModel, table=True):
    """A physical cable from an appliance port to EITHER another appliance
    port OR a host interface (exactly one peer). Each endpoint is cabled at
    most once — enforced by the unique constraint/indexes below; the broader
    "a port can't be both port_id and peer_port_id across rows" rule is
    enforced in the router."""
    __tablename__ = "appliance_link"
    __table_args__ = (
        # Each port/interface is cabled once. SQLite treats multiple NULLs as
        # distinct, so the nullable peer columns can stay unique.
        UniqueConstraint("port_id", name="uq_link_port"),
        Index("uq_link_peer_port_id", "peer_port_id", unique=True),
        Index("uq_link_peer_interface_id", "peer_interface_id", unique=True),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    port_id: UUID = Field(
        foreign_key="appliance_port.id", index=True, ondelete="CASCADE"
    )
    peer_port_id: Optional[UUID] = Field(
        default=None,
        foreign_key="appliance_port.id",
        index=True,
        ondelete="CASCADE",
    )
    peer_interface_id: Optional[UUID] = Field(
        default=None,
        foreign_key="interface.id",
        index=True,
        ondelete="CASCADE",
    )
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)

    @model_validator(mode="after")
    def _check_peer(self):
        # Documents the invariant and enforces it on any `model_validate`
        # path. (Table instances built directly via the ORM bypass this —
        # the router validates there too.)
        has_port = self.peer_port_id is not None
        has_iface = self.peer_interface_id is not None
        if has_port == has_iface:
            raise invalid("link_peer_required")
        if self.peer_port_id is not None and self.peer_port_id == self.port_id:
            raise invalid("port_self_link")
        return self


class ApplianceLinkCreate(BaseModel):
    """`port_id` comes from the URL path; the body carries exactly one peer."""
    peer_port_id: Optional[UUID] = None
    peer_interface_id: Optional[UUID] = None

    @model_validator(mode="after")
    def _check_peer(self):
        if (self.peer_port_id is not None) == (
            self.peer_interface_id is not None
        ):
            raise invalid("link_peer_required")
        return self


class ApplianceLinkRead(BaseModel):
    id: UUID
    port_id: UUID
    peer_port_id: Optional[UUID] = None
    peer_interface_id: Optional[UUID] = None


# ---- Host links (host-to-host cabling) ------------------------------

class HostLink(SQLModel, table=True):
    """A physical cable directly between two host interfaces (no appliance
    in the path) — e.g. a Ceph replication link or a hypervisor uplink.
    Each interface is cabled at most once; that rule spans appliance_link
    and host_link and is enforced in the router."""
    __tablename__ = "host_link"
    __table_args__ = (
        # Canonical ordering (a<b) + a unique pair backstop; plus each
        # endpoint unique on its own column. SQLite NULLs N/A here (both
        # NOT NULL).
        UniqueConstraint("interface_a_id", "interface_b_id", name="uq_host_link_pair"),
        Index("uq_host_link_iface_a", "interface_a_id", unique=True),
        Index("uq_host_link_iface_b", "interface_b_id", unique=True),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    interface_a_id: UUID = Field(
        foreign_key="interface.id", index=True, ondelete="CASCADE"
    )
    interface_b_id: UUID = Field(
        foreign_key="interface.id", index=True, ondelete="CASCADE"
    )
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)

    @model_validator(mode="after")
    def _check(self):
        if self.interface_a_id == self.interface_b_id:
            raise invalid("interface_self_link")
        return self


class HostLinkCreate(BaseModel):
    """`interface_id` comes from the URL path; the body carries the peer."""
    peer_interface_id: UUID


class HostLinkRead(BaseModel):
    id: UUID
    interface_a_id: UUID
    interface_b_id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


# ---- Interface→bridge attachments (HA VM placement, #75) -------------

class InterfaceBridge(SQLModel, table=True):
    """A logical attachment of a VM interface to a 'virtual bridge' — an
    interface on one of the VM's eligible parent (hypervisor) nodes. So
    whichever node the VM lands on after HA migration, a usable bridge is
    pre-mapped. MANY-TO-MANY (a VM interface attaches to a bridge per parent
    node; a bridge carries many VM interfaces) — NOT subject to the
    cabled-once rule that governs physical cables."""
    __tablename__ = "interface_bridge"
    __table_args__ = (
        # Only the PAIR is unique; the individual columns are NOT (a VM
        # interface attaches to several bridges, a bridge carries several VM
        # interfaces).
        UniqueConstraint(
            "vm_interface_id", "bridge_interface_id", name="uq_interface_bridge_pair"
        ),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    vm_interface_id: UUID = Field(
        foreign_key="interface.id", index=True, ondelete="CASCADE"
    )
    bridge_interface_id: UUID = Field(
        foreign_key="interface.id", index=True, ondelete="CASCADE"
    )
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)

    @model_validator(mode="after")
    def _check(self):
        if self.vm_interface_id == self.bridge_interface_id:
            raise invalid("interface_self_bridge")
        return self


class InterfaceBridgeCreate(BaseModel):
    """`vm_interface_id` comes from the URL path; the body carries the bridge."""
    bridge_interface_id: UUID


class InterfaceBridgeRead(BaseModel):
    id: UUID
    vm_interface_id: UUID
    bridge_interface_id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime


# ---- Appliance create / read / update -------------------------------

class NetworkApplianceCreate(NetworkApplianceBase):
    site_id: UUID
    # AP only — Wifis the appliance broadcasts. Ignored for router/switch.
    wifi_ids: List[UUID] = []
    # Optional bulk port generation: create ports numbered 1..port_count with
    # `port_defaults` applied to each. Omit to create an appliance with no
    # ports (add them individually later).
    port_count: Optional[int] = Field(default=None, ge=1, le=1024)
    port_defaults: Optional[AppliancePortDefaults] = None
    panel_layout: Optional[PanelLayout] = None


class ApplianceRead(NetworkApplianceBase):
    id: UUID
    site_id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime
    panel_layout: Optional[PanelLayout] = None
    # Populated by the router (not ORM relationships).
    wifi_ids: List[UUID] = []
    ports: List[AppliancePortRead] = []
    links: List[ApplianceLinkRead] = []


class ApplianceUpdate(RefusesNull, SQLModel):
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"name", "site_id", "managed"})
    name: Optional[str] = Field(default=None, max_length=NAME_MAX)
    model: Optional[str] = Field(default=None, max_length=NAME_MAX)
    description: Optional[str] = Field(default=None, max_length=DESCRIPTION_MAX)
    site_id: Optional[UUID] = None
    management_ip: Optional[ManagementIp] = Field(default=None, max_length=IP_MAX)
    management_mac: Optional[Mac] = Field(default=None, max_length=MAC_MAX)
    # Send `null` to detach from any management network; omit to leave as-is.
    management_network_id: Optional[UUID] = None
    # Omitted = unchanged; null is refused (NOT NULL). False needs no
    # management IP / MAC / network on the merged row (#529).
    managed: Annotated[Optional[bool], schema_doc.NOT_NULL] = None
    # Replace semantics (like HostUpdate.label_ids): None = leave untouched,
    # [] = clear all, [...] = set exactly these.
    wifi_ids: Optional[List[UUID]] = None
    # External-ownership tag (see NetworkApplianceBase). exclude_unset
    # semantics: omit to leave untouched, send null to clear.
    external_source: Optional[str] = Field(default=None, max_length=32)
    external_id: Optional[str] = Field(default=None, max_length=128)
    # exclude_unset: omit to leave as-is, null to go back to the default drawing.
    panel_layout: Optional[PanelLayout] = None


# The most ports a front panel may hold once its blocks are turned into ports
# (same ceiling as `port_count` on create): a range is two numbers, and
# 1..65535 would otherwise be a click away.
PANEL_PORTS_MAX = 1024


class PanelPortNumber(BaseModel):
    """One entry of the panel save's `port_numbers` (#512): the number an
    existing port ends up on. A drag in the editor renumbers every port it
    shifts; the cable, bond, uplink and settings follow the port."""
    port_id: UUID
    number: int = Field(ge=0, le=65535)


class PanelPrintedNumber(BaseModel):
    """One entry of the panel save's `printed_numbers` (#519): the number the
    port at a FINAL place prints (null = none). Keyed by place, so it names
    the ports this save creates as well as the existing ones."""
    number: int = Field(ge=0, le=65535)
    printed_number: Optional[int] = Field(ge=0, le=65535)


class AppliancePanelUpdate(BaseModel):
    """PUT /api/appliances/{id}/panel (#177): the layout is where ports come
    from. Saving stores the layout AND makes the ports match it, in one
    transaction: every number inside a block that has no port yet is created
    with `port_defaults`, every port outside every block is deleted (exactly
    as the port DELETE does — its cable and its bond membership go with it).
    An access point's intrinsic uplink is never created nor deleted here.

    `panel_layout` is required: null goes back to the default drawing, which
    draws every port, so it creates and deletes nothing.

    `range_defaults` (#192) gives the ports created inside a range their own
    defaults; a created port in no range takes `port_defaults`. The ranges
    are not stored — the layout stays a drawing.

    `port_numbers` (#512) renumbers existing ports first: the layout's
    creates and deletes then go by the FINAL numbers. A block's `holes`
    (#511) delete the port there, unless it is connected (409).

    `printed_numbers` (#519) sets what the port at each listed final place
    prints, last. An unlisted port keeps its printed number; an unlisted
    port this save creates prints its place when no other port does, else
    nothing. Two ports on one printed number is a 409."""
    panel_layout: Optional[PanelLayout]
    port_defaults: Optional[AppliancePortDefaults] = None
    range_defaults: List[AppliancePortRangeDefaults] = Field(
        default=[], max_length=PANEL_BLOCKS_MAX
    )
    port_numbers: List[PanelPortNumber] = Field(default=[], max_length=PANEL_PORTS_MAX)
    printed_numbers: List[PanelPrintedNumber] = Field(default=[], max_length=PANEL_PORTS_MAX)

    @model_validator(mode="after")
    def _ranges_disjoint(self):
        spans = sorted((r.first, r.last) for r in self.range_defaults)
        for (_, prev_last), (first, _) in zip(spans, spans[1:]):
            if first <= prev_last:
                raise invalid("port_ranges_overlap")
        if len({m.port_id for m in self.port_numbers}) != len(self.port_numbers):
            raise invalid("panel_port_moved_twice")
        seen: set[int] = set()
        for entry in self.printed_numbers:
            if entry.number in seen:
                raise invalid("panel_printed_place_twice", number=entry.number)
            seen.add(entry.number)
        return self



# =====================================================================
# Cross-resource validation helpers
# =====================================================================

def assert_ip_in_subnet(ip: str, subnet: str) -> None:
    """Raise ValueError if `ip` is not contained in `subnet`."""
    net = ip_network(subnet, strict=False)
    if ip_address(ip) not in net:
        raise invalid("ip_outside_subnet", ip=ip, subnet=subnet)


def find_ip_collision_in_network(
    session,
    network_id,
    ip: str,
    exclude_interface_id=None,
    exclude_vip_id=None,
    exclude_appliance_id=None,
    exclude_member_id=None,
) -> "Optional[ApiError]":
    """Check the (network_id, ip) pair across the `interface`, `vip` and
    `network_appliance` (management IP) tables, and the `overlay_ip` of a
    hostless member of the overlay that owns the network (#401). Returns the
    409 to raise (`ip_used_by_*`, #332), or None if the IP is free.

    `interface` and `vip` each have a DB-level UniqueConstraint("network_id",
    "ip"), so collisions WITHIN those tables are caught for free; this helper
    covers the CROSS-table cases the DB cannot enforce — including an
    appliance whose `management_network_id`/`management_ip` lands on a value
    already taken by an interface, VIP or another appliance.
    """
    from sqlmodel import select  # local import: keep models.py decoupled

    from db_lock import lock_row

    # Held before looking (#542): of two requests taking one address at
    # once, the second waits and finds it taken.
    lock_row(session, Network, network_id)
    stmt = select(Interface).where(
        Interface.network_id == network_id, Interface.ip == ip
    )
    if exclude_interface_id is not None:
        stmt = stmt.where(Interface.id != exclude_interface_id)
    iface = session.exec(stmt).first()
    if iface:
        return api_error("ip_used_by_interface", ip=ip)

    stmt = select(Vip).where(Vip.network_id == network_id, Vip.ip == ip)
    if exclude_vip_id is not None:
        stmt = stmt.where(Vip.id != exclude_vip_id)
    vip = session.exec(stmt).first()
    if vip:
        return api_error("ip_used_by_vip", ip=ip)

    stmt = select(NetworkAppliance).where(
        NetworkAppliance.management_network_id == network_id,
        NetworkAppliance.management_ip == ip,
    )
    if exclude_appliance_id is not None:
        stmt = stmt.where(NetworkAppliance.id != exclude_appliance_id)
    appliance = session.exec(stmt).first()
    if appliance:
        return api_error("ip_used_by_appliance", ip=ip)

    stmt = (
        select(OverlayMember.id)
        .join(Overlay, Overlay.id == OverlayMember.overlay_id)
        .where(
            Overlay.network_id == network_id,
            OverlayMember.host_id.is_(None),
            OverlayMember.overlay_ip == ip,
        )
    )
    if exclude_member_id is not None:
        stmt = stmt.where(OverlayMember.id != exclude_member_id)
    if session.exec(stmt).first() is not None:
        return api_error("ip_used_by_overlay_member", ip=ip)

    return None


def assert_network_coherent(
    subnet: str,
    dhcp_start: Optional[str],
    dhcp_end: Optional[str],
    gateway: Optional[str],
) -> None:
    """A network's cross-field rules, ONE copy: the create model's validator
    and the update route (after merging a partial update into the record).

    Containment comes before order: an address of the other IP version is
    simply outside, while ordering it against one of the subnet's raises
    TypeError — a 500 instead of the 422 (#424)."""
    net = ip_network(subnet, strict=False)
    if (dhcp_start is None) != (dhcp_end is None):
        raise invalid("dhcp_range_incomplete")
    if dhcp_start and dhcp_end:
        start_ip = ip_address(dhcp_start)
        end_ip = ip_address(dhcp_end)
        if start_ip not in net or end_ip not in net:
            raise invalid("dhcp_range_outside_subnet")
        if start_ip > end_ip:
            raise invalid("dhcp_range_reversed")
    if gateway and ip_address(gateway) not in net:
        raise invalid("gateway_outside_subnet")


# =====================================================================
# Auto-refresh of `updated_at` on every flush
# =====================================================================

@event.listens_for(_SASession, "before_flush")
def _refresh_updated_at(session, _flush_context, _instances):
    now = _now_utc()
    for obj in session.dirty:
        if hasattr(obj, "updated_at"):
            obj.updated_at = now


# =====================================================================
# AUTH (request bodies)
# =====================================================================

class RegisterRequest(BaseModel):
    # Length caps mirror the `User` table (USERNAME_MAX / PASSWORD_MAX /
    # NAME_MAX) so a multi-megabyte body short-circuits at Pydantic
    # validation instead of riding through `assert_password_compliant`
    # and the argon2 hasher. `min_length=1` rejects empty strings up
    # front so the duplicate-username SELECT and the policy check stay
    # cheap.
    username: Username = Field(min_length=1, max_length=USERNAME_MAX)
    password: str = Field(min_length=1, max_length=PASSWORD_MAX)
    full_name: Optional[str] = Field(default=None, max_length=NAME_MAX)
    email: Email = Field(default=None, max_length=EMAIL_MAX)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=USERNAME_MAX)
    password: str = Field(min_length=1, max_length=PASSWORD_MAX)


class AccountDeleteRequest(BaseModel):
    """`DELETE /api/users/me` (#306): a local account confirms with its
    current password; an OIDC one has none to give."""
    password: Optional[str] = Field(default=None, max_length=PASSWORD_MAX)


class PasswordChangeRequest(BaseModel):
    old_password: str = Field(min_length=1, max_length=PASSWORD_MAX)
    new_password: str = Field(min_length=1, max_length=PASSWORD_MAX)


class MfaSetupRequest(BaseModel):
    # Password re-auth: a hijacked session must not be able to enrol its
    # own authenticator.
    password: str = Field(min_length=1, max_length=PASSWORD_MAX)


class MfaCodeRequest(BaseModel):
    # A 6-digit TOTP or a recovery code (xxxxx-xxxxx); the router tells
    # them apart by shape.
    code: str = Field(min_length=1, max_length=32)


class MfaDisableRequest(BaseModel):
    password: str = Field(min_length=1, max_length=PASSWORD_MAX)
    code: str = Field(min_length=1, max_length=32)


# =====================================================================
# USER API TOKEN — a user's personal `ipmz_` credentials (#319), several
# per user, each named and scoped `read` or `read-write`. Only the SHA-256
# of the token is stored: it is 256-bit random, so a slow hash buys nothing
# and would cost every request. The token is shown once, at creation.
# =====================================================================

class UserApiToken(SQLModel, table=True):
    __tablename__ = "user_api_token"
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    user_id: UUID = Field(foreign_key="user.id", index=True, ondelete="CASCADE")
    name: str = Field(max_length=NAME_MAX)
    scope: str = Field(max_length=10)
    # SHA-256 hex of the token — the lookup key.
    token_hash: str = Field(index=True, unique=True, max_length=64)
    # Last 4 characters, to tell tokens apart in the list (`ipmz_…a3f9`).
    hint: str = Field(max_length=8)
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    # Written at most once a minute (dependencies.touch_last_used).
    last_used_at: Optional[datetime] = Field(default=None, sa_type=UtcDateTime)


ApiTokenScope = Annotated[str, _one_of(API_TOKEN_SCOPES, "api_token_scope_invalid")]


class RevokedSession(SQLModel, table=True):
    """A browser session ended by `POST /api/logout` before its `exp` (#463).
    Each session JWT carries its own id (`jti`); `verify_jwt` refuses one
    listed here. Only that session ends — "Sign out everywhere" and a
    password change still go through `User.session_version`. A row is
    useless once the JWT would have expired anyway: logout prunes those."""
    __tablename__ = "revoked_session"
    jti: str = Field(primary_key=True, max_length=64)
    expires_at: datetime = Field(index=True, nullable=False, sa_type=UtcDateTime)


class UserApiTokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=NAME_MAX)
    scope: ApiTokenScope


class UserApiTokenUpdate(RefusesNull, BaseModel):
    """Rename and/or lower the scope (#386). Each field is optional, an
    omitted one is left as it is. The scope only goes down (`read-write` →
    `read`); raising it is a new token (#319), refused in the route."""
    NOT_NULL: ClassVar[frozenset[str]] = frozenset({"name", "scope"})
    name: Optional[str] = Field(default=None, min_length=1, max_length=NAME_MAX)
    scope: Optional[ApiTokenScope] = None


class UserApiTokenRead(BaseModel):
    id: UUID
    name: str
    scope: str
    hint: str
    created_at: datetime
    last_used_at: Optional[datetime] = None


class UserApiTokenCreated(UserApiTokenRead):
    # The token itself, in this response only.
    token: str


# =====================================================================
# SITE SPEEDTEST — append-only history. Pruned to 30 days on insert.
# =====================================================================

class SiteSpeedtestBase(SQLModel):
    download_mbps: float = Field(ge=0)
    upload_mbps: float = Field(ge=0)
    ping_ms: Optional[float] = Field(default=None, ge=0)
    server: Optional[str] = Field(default=None, max_length=NAME_MAX)
    isp: Optional[str] = Field(default=None, max_length=NAME_MAX)


class SiteSpeedtest(SiteSpeedtestBase, table=True):
    __tablename__ = "site_speedtest"
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    site_id: UUID = Field(
        foreign_key="site.id", index=True, ondelete="CASCADE"
    )
    # NULLABLE since tenant service-account tokens: a row created by an
    # `ipmzt_` token has no owning user (user_id IS NULL) and is attributed
    # to the token via `created_by_token_id`. Personal- and member-created
    # rows still set user_id.
    user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="CASCADE"
    )
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Audit link to the tenant service-account token that created this row,
    # if any. NULL for rows created by a real user. SET NULL on token delete
    # so the row survives, just loses the provenance pointer.
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    measured_at: datetime = Field(
        default_factory=_now_utc, nullable=False, index=True, sa_type=UtcDateTime
    )


class SiteSpeedtestRead(SiteSpeedtestBase):
    id: UUID
    site_id: UUID
    user_id: Optional[UUID] = None
    tenant_id: Optional[UUID] = None
    created_by_token_id: Optional[UUID] = None
    measured_at: datetime


class AgentReport(BaseModel):
    """Payload sent by the speedtest agent. Bounds are deliberate: a
    stolen ipmz_ token must not be able to persist NaN/Infinity (breaks
    JSON re-serialization) or megabyte-sized server/isp strings."""
    download_mbps: float = PydanticField(ge=0, allow_inf_nan=False)
    upload_mbps: float = PydanticField(ge=0, allow_inf_nan=False)
    ping_ms: Optional[float] = PydanticField(
        default=None, ge=0, allow_inf_nan=False
    )
    server: Optional[str] = PydanticField(default=None, max_length=200)
    isp: Optional[str] = PydanticField(default=None, max_length=200)

    @field_validator("server", "isp")
    @classmethod
    def _fit_the_column(cls, v):
        # A name too long is cut, not a measurement refused (#562).
        return v[:NAME_MAX] if v else v

    public_ip: Optional[Annotated[str, schema_doc.IP_ANY]] = None

    @field_validator("public_ip")
    @classmethod
    def _validate_ip(cls, v):
        if v is None:
            return v
        try:
            return _normalize_ip(v)
        except ValueError:
            raise invalid("ipv4_address_invalid")


# Resolve the forward reference on SiteRead.latest_speedtest now that
# SiteSpeedtestRead is defined.
SiteRead.model_rebuild()


# Every per-user-owned table that carries (user_id, tenant_id,
# created_by_token_id). Single source of truth for the workspace scope
# conversions (routers/workspace.py) and the transfer empty-workspace
# checks (routers/transfer.py): a model missing here gets ORPHANED by
# convert-to-tenant (its rows stay personal while their parents move)
# and silently CASCADE-deleted by convert-to-personal (its rows keep the
# tenant_id of the tenant being dissolved). Update this tuple whenever a
# new owned table is added.
# =====================================================================
# UPLINK (#361) — the Internet line a router's WAN port is on. A site with a
# fibre line and an LTE backup has two WAN ports, each with its own uplink:
# what kind of line, whose, the public address, the subscription and its
# part (primary / failover / balanced). One per WAN port at most; it dies
# with the port. The site's own `public_subnet` and subscription stay the
# site's main line; the agent's reported address is matched against the
# uplinks at read time, never stored on one.
# =====================================================================

# CLOSED sets: the drawings tell a cellular line and a failover apart.
ALLOWED_UPLINK_KINDS = {"fiber", "dsl", "cable", "cellular", "satellite", "wireless", "other"}
ALLOWED_UPLINK_ROLES = {"primary", "failover", "balanced"}
UPLINK_ROLE_DEFAULT = "primary"


def _validate_public_address(v: Optional[str]) -> Optional[str]:
    """An IP or a CIDR, normalised (`203.0.113.8`, `198.51.100.0/29`)."""
    if v is None or not v.strip():
        return None
    v = v.strip()
    try:
        if "/" in v:
            return str(ip_network(v, strict=False))
        return str(ip_address(v))
    except ValueError:
        raise invalid("uplink_address_invalid")


class UplinkBase(SQLModel):
    kind: Annotated[str, enum_of(ALLOWED_UPLINK_KINDS)] = Field(max_length=16)
    role: Annotated[str, enum_of(ALLOWED_UPLINK_ROLES)] = Field(default=UPLINK_ROLE_DEFAULT, max_length=16)
    # The ISP or mobile carrier, as the user calls it.
    carrier: Optional[str] = Field(default=None, max_length=NAME_MAX)
    # The line's public IP or subnet, when it has a fixed one.
    public_address: Annotated[Optional[str], schema_doc.PUBLIC_ADDRESS] = Field(default=None, max_length=SUBNET_MAX)
    # The subscription, in Mbit/s.
    download_mbps: Optional[FiniteFloat] = Field(default=None, ge=0)
    upload_mbps: Optional[FiniteFloat] = Field(default=None, ge=0)

    @field_validator("kind")
    @classmethod
    def _kind(cls, v):
        if v not in ALLOWED_UPLINK_KINDS:
            raise invalid("uplink_kind_invalid", allowed=sorted(ALLOWED_UPLINK_KINDS))
        return v

    @field_validator("role")
    @classmethod
    def _role(cls, v):
        if v not in ALLOWED_UPLINK_ROLES:
            raise invalid("uplink_role_invalid", allowed=sorted(ALLOWED_UPLINK_ROLES))
        return v

    @field_validator("carrier")
    @classmethod
    def _carrier(cls, v):
        return v.strip() or None if isinstance(v, str) else v

    @field_validator("public_address")
    @classmethod
    def _address(cls, v):
        return _validate_public_address(v)


class Uplink(UplinkBase, table=True):
    __tablename__ = "uplink"
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    port_id: UUID = Field(foreign_key="appliance_port.id", unique=True, index=True, ondelete="CASCADE")
    user_id: Optional[UUID] = Field(default=None, foreign_key="user.id", index=True, ondelete="CASCADE")
    tenant_id: Optional[UUID] = Field(default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE")
    created_by_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", index=True, ondelete="SET NULL"
    )
    created_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)
    updated_at: datetime = Field(default_factory=_now_utc, nullable=False, sa_type=UtcDateTime)


class UplinkWrite(UplinkBase):
    """PUT …/ports/{port_id}/uplink: the whole uplink, replacing any."""


class UplinkRead(UplinkBase):
    id: UUID
    port_id: UUID
    created_at: datetime
    updated_at: datetime


OWNED_MODELS = (
    Site,
    Wifi,
    Network,
    Interface,
    Vip,
    IpReservation,
    Host,
    Label,
    Cluster,
    SiteVpn,
    SiteSpeedtest,
    NetworkAppliance,
    AppliancePort,
    ApplianceLink,
    Bond,
    HostLink,
    InterfaceBridge,
    # A mesh moves with its workspace, network and all (#343).
    Overlay,
    OverlayMember,
    OverlayRoute,
    Uplink,
)


# =====================================================================
# AUDIT EVENT — append-only activity log. NOT an owned resource: there's
# no per-user ownership column; reads are admin-gated and tenant-filtered
# (a tenant admin sees their tenant's events; account-level events have
# tenant_id NULL). Rows are written by `backend/audit.py` and never updated.
# =====================================================================

class AuditEvent(SQLModel, table=True):
    __tablename__ = "audit_event"
    __table_args__ = (
        Index("ix_audit_tenant_created", "tenant_id", "created_at"),
        Index("ix_audit_actor_created", "actor_user_id", "created_at"),
        Index("ix_audit_action", "action"),
    )
    id: UUID = Field(default_factory=uuid4, primary_key=True)
    created_at: datetime = Field(
        default_factory=_now_utc, nullable=False, index=True, sa_type=UtcDateTime
    )
    # See ALLOWED_AUDIT_CATEGORIES.
    category: str = Field(max_length=16)
    # Convention: "<resource>.<verb>" — e.g. "host.create",
    # "member.role_change", "auth.login.failed".
    action: str = Field(max_length=64)
    # NULL for account-level events (login, registration); set for events
    # scoped to a tenant. CASCADE so deleting a tenant drops its log.
    tenant_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant.id", index=True, ondelete="CASCADE"
    )
    # Who did it. A real user OR a service-account token (mutually exclusive
    # in practice). Both SET NULL on delete so the row survives with just the
    # persisted `actor_label`.
    actor_user_id: Optional[UUID] = Field(
        default=None, foreign_key="user.id", index=True, ondelete="SET NULL"
    )
    actor_token_id: Optional[UUID] = Field(
        default=None, foreign_key="tenant_token.id", ondelete="SET NULL"
    )
    # Human-readable actor at the time of the event: username, "svc:<name>",
    # the attempted username on a failed login, or "anonymous".
    actor_label: str = Field(max_length=NAME_MAX)
    # What was acted on. `target_id` is a UUID-as-string, deliberately NOT a
    # FK — the target may be deleted, and the log must outlive it.
    target_type: Optional[str] = Field(default=None, max_length=32)
    target_id: Optional[str] = Field(default=None, max_length=64)
    target_label: Optional[str] = Field(default=None, max_length=NAME_MAX)
    # Request context (best-effort).
    status: Optional[int] = Field(default=None)
    method: Optional[str] = Field(default=None, max_length=8)
    path: Optional[str] = Field(default=None, max_length=255)
    ip: Optional[str] = Field(default=None, max_length=IP_MAX)
    request_id: Optional[str] = Field(default=None, max_length=64)
    # Arbitrary structured extras (e.g. old/new role). JSON column, like
    # Network.dhcp_dns. Named `event_metadata` because `metadata` is reserved
    # by SQLAlchemy's declarative base.
    event_metadata: Optional[dict] = Field(
        default=None, sa_column=Column("event_metadata", JSON, nullable=True)
    )

    @field_validator("category")
    @classmethod
    def _validate_category(cls, v):
        if v not in ALLOWED_AUDIT_CATEGORIES:
            raise invalid("audit_category_invalid", allowed=sorted(ALLOWED_AUDIT_CATEGORIES))
        return v


class AuditEventRead(SQLModel):
    id: UUID
    created_at: datetime
    category: str
    action: str
    tenant_id: Optional[UUID] = None
    actor_user_id: Optional[UUID] = None
    actor_token_id: Optional[UUID] = None
    actor_label: str
    target_type: Optional[str] = None
    target_id: Optional[str] = None
    target_label: Optional[str] = None
    status: Optional[int] = None
    method: Optional[str] = None
    path: Optional[str] = None
    ip: Optional[str] = None
    request_id: Optional[str] = None
    event_metadata: Optional[dict] = None

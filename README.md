# System Locker Simple — Python

Official Python client for the **[System Locker Simple](https://systemlocker.net/documentation/simple-auth)** protocol
(`POST /auth`): one request, one answer. No sessions, no heartbeats, no
signatures — the right fit when the machine running the check is one you
control. For software distributed to untrusted machines,
use a **[Bedrock](https://systemlocker.net/documentation/bedrock)** client instead: it verifies an Ed25519 signature on every
response. Not sure which protocol fits? See [License Desktop Software](https://systemlocker.net/solutions/license-desktop-software).

## Install

```sh
pip install systemlocker-simple
```

Zero dependencies — standard library only. Python 3.10+. Fully typed.

## Quickstart

```python
from systemlocker_simple import Client, Config

client = Client(Config(
    system_id="abcdefghijklmnopqrst",  # from the dashboard
    version="1.0.0",
    # hwid stays "1" unless you want device locking.
))

try:
    ok = client.authenticate_with_key("SL-XXXX-XXXX-XXXX")
except Exception:
    raise SystemExit(1)  # transport / server error — never counts as licensed

if not ok:
    raise SystemExit(1)  # rejected — block the action

# …run the gated action…
```

## Operations

| Operation                          | Method                                                                                        |
| ---------------------------------- | --------------------------------------------------------------------------------------------- |
| Check a license key                | `authenticate_with_key(key)`                                                                  |
| Check username + password          | `authenticate_with_password(user, password)`                                                  |
| Key expiry (`Never` or a UTC date) | `key_expiration_for_key` / `key_expiration_for_password`                                      |
| Server-side variable               | `get_variable(name, key="")`                                                                  |
| Self-service HWID reset            | `reset_hwid_for_key` / `reset_hwid_for_password` → `ResetOutcome.GRANTED`/`DENIED`/`TOO_SOON` |

Errors raise `SimpleError` whose `kind` separates infrastructure problems
(`Transport`, `Server`) from license denials (`Denied` with the server's raw
reason: `frozen`, `hwid banned`, `expired key`, …), Google-SSO cases (`SSO`,
with `sso_link(error)` for the portal URL), `LOCAL_FAILURE` when an opt-in
SL-HWID device identity cannot be produced (see below), and unrecognized
reasons (`UnknownReason`, raw string carried).

## Management API (server-side tooling)

```python
client = Client(Config(system_id=…, version="1.0.0", api_key="…"))

count = client.management().redeemed_user_count()
keys = client.management().generate_keys(EXPIRY_ONE_MONTH, 10, "june-batch")
```

Management uses the [Management API v2](https://systemlocker.net/documentation/management-api) (`/api/v2`). Set `api_key` to a
scoped `slm_…` bearer credential created for this system, and keep it on
servers you control. Authentication does not use it.

`permissions()` lists the credential's scopes, and `request(method, path, data)` calls any v2
resource path, such as `/systems/{systemId}/nightflyer`, returning
the response's decoded `data`. The server enforces each credential's scopes.
A non-2xx response raises a `SimpleError` whose `reason` is the server's error code, such as `INSUFFICIENT_SCOPE`.

| Helper | Scope |
| --- | --- |
| User count (refreshed periodically by the server) | `systems.read` |
| Key status (`user`, `mikros` or `unclaimed`) and expiry | `keys.read` |
| Key generation (duration presets start at redemption; one key per line) | `keys.create` |
| Administrative HWID resets and `add_time(license_key, seconds)` | `keys.update` |
| Key deletion | `keys.delete` |

Mutation helpers return the response's JSON data as text. A key with no
fixed expiry is reported as permanent only once redeemed: an unredeemed
duration key has no expiry timestamp yet either.

**Upgrading from the previous management API:** `reset_hwid(license_key)` no longer takes an `as_admin` argument; self-service resets
stay on `Client.reset_hwid_for_key`. `adjust_expiry` has been removed because there is no
equivalent v2 operation — use `add_time(license_key, seconds)` to extend a key instead.
Custom HTTP clients must also implement `request_json(method, url, data, headers)` to use management; form-only clients keep working for authentication.

## Google SSO (account authentication)

Accounts created through Google sign-in have no local password on the
server. A `username`/`password` check for such an account fails with an
`sso`, `ssoexp`, or `ssowrong` reason that embeds the portal URL where the
user completes Google sign-in and receives a system-specific password
(valid 180 days) to use as their account password. There is no callback;
the user transcribes the generated password into your login form and you
simply retry.

Deliver the portal link to your user through your own channel (API response,
email, chat).

```python
from systemlocker_simple import ErrorKind, SimpleError, sso_link

try:
    client.authenticate_with_password(username, password)
except SimpleError as error:
    if error.kind is ErrorKind.SSO:
        # sso / ssoexp / ssowrong — the portal URL is embedded in the error.
        portal = sso_link(error)
        send_to_user(user, portal)  # your channel: API response, email, chat…
        return
    raise  # any other denial
```

`google_sso_url(system_id)` (or `client.google_sso_url()`) builds the same
portal URL before any denial, if you already know the account signs in
through Google.

## Device identifiers (HWID)

The default derivation is a plain hardware hash:

```python
from systemlocker_simple.hwid import device_hwid

config.hwid = device_hwid()
```

Derives a stable identifier from the machine GUID, hardware UUID, CPU id,
and MAC (Windows and Linux). It stays available, but it is the weaker
option: the hash over-fits a handful of hardware values, so swapping a disk
or NIC — or cloning the machine into a VM — changes the HWID and forces your
user through a device reset. A developer-supplied stable value works just as
well. Set `config.hwid = "1"` only to explicitly disable device locking.

### Fault-tolerant HWID (SL-HWID), opt-in

```python
config = Config(hwid_mode="sl-hwid")  # default is "legacy"
```

SL-HWID derives the HWID from a random key locked behind threshold secret
sharing instead of hashing hardware directly. It is fault tolerant and cross
platform (Windows, macOS, Linux), combines **14 hardware factors**, and any
two of them can fail or change without changing the HWID; drifted factors
are quietly re-absorbed after each successful authentication. The module's
own persisted value is hard-locked, so copied state cannot stand in for
changed hardware.

Things to know before enabling it:

- **The HWID changes.** SL-HWID produces a new opaque identifier, so a
  deployment switching from the legacy hash (or a custom value) must reset
  its claimed HWIDs once, at rollout — per key, self-service, or
  system-wide through the management API — or users will hit `hwid`
  mismatches.
- **Storage is shared.** The enrollment lives in one per-machine location
  (the registry on Windows, an application-support directory elsewhere),
  shared by every System Locker client on the device. Configure
  `sl_hwid_store` only when you deliberately need separate device state.
- **Re-activation exists.** If hardware drifts past the recovery threshold,
  requests fail with a `LOCAL_FAILURE` error and the user needs a reset.

SL-HWID is the right choice for a **launcher**: a Simple-based launcher that
opens a Bedrock-protected program reports exactly the HWID the Bedrock
client reports, because both share the same per-machine enrollment. The key
the user already activated in the launcher works for the protected program
too — one device, one HWID, no `hwid` mismatch between the two.

SL-HWID changes the device identifier only. It does not change what the
Simple protocol guarantees: responses are still unsigned, so only use this
client on machines you control.

An explicit `hwid` value (including `"1"`) always wins over both modes.

## Documentation

- [Simple API Reference](https://systemlocker.net/documentation/simple-auth): stateless `POST /auth` checks, responses, and self-service HWID resets
- [License Desktop Software](https://systemlocker.net/solutions/license-desktop-software): choosing between Simple, Bedrock, and Nightflyer
- [Management API Reference](https://systemlocker.net/documentation/management-api): scoped v2 credentials, key generation, and administration
- [Server-side Variables Reference](https://systemlocker.net/documentation/variables): retrieving protected values for licensed users
- [SL-HWID Integration Guide](https://systemlocker.net/documentation/sl-hwid): fault-tolerant hardware binding shared across System Locker clients

## Security

> [!WARNING]
> Watch this repository (Watch → Custom → Releases) and update your
> dependency when a release ships: releases regularly add security
> enhancements.

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately through the
System Locker support channels, not via public issues.

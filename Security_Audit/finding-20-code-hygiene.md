# Finding 20 — Code-hygiene / latent-bug cluster

**Severity: 2 / 20** (individually low; listed together because each is a
latent hazard that could become exploitable after future edits)

## Items

### 20a. `e32_send_fixed()` copies with no length check
`Radio/ebyte_e32.c` (~line 150): `uint8_t packet[512]` with a comment that
"length is not checked, so a caller passing more than 509 bytes overflows it".
Current callers max out at `RADIO_MAX_PACKET_SIZE` (371), so it is safe today —
but one careless future caller is a stack overflow on Core 1.
**Fix:** clamp/return an error when `length + 3 > sizeof(packet)`.

### 20b. Cross-core handoff of queued site actions uses plain `volatile bool` flags
`mesh_network_v1.c`: Core 0 writes `pending_*` buffers then sets the
`pending_*_active` flags; Core 1 tests the flag then reads the buffers. There
is no memory barrier or lock on this handoff. On a single-core-issue RP2040
the ordering happens to hold in practice, but the compiler is free to reorder
and the pattern is fragile (the same for `site_stats_*` written by Core 1 and
read by Core 0 — documented as an accepted torn read).
**Fix:** use `atomic` flags with release/acquire semantics (`atomic_store_explicit`
/ `atomic_load_explicit`), or copy under the existing mutex.

### 20c. `site_decode_arg()` matches parameter names with `strstr`
`Website/site_server.c` (~line 355): `strstr(query, "message=")` will match
inside another parameter's value (e.g. `?note=message=hello&message=real`
yields `hello`). A confused client (or an attacker crafting requests through
a proxy) can make the node act on an argument the operator didn't intend.
**Fix:** parse the query string parameter-by-parameter, anchored at the start
of the string or after `&`.

### 20d. `site_send_status()` can truncate the body mid-response
`Website/site_server.c`: the status `body` is formatted into a 256-byte
`header` buffer; on truncation the declared `Content-Length` no longer matches
the bytes sent, desynchronising the keep-alive connection. All current bodies
are short, so it is latent only.
**Fix:** send header and body separately with the true length.

### 20e. `chacha20_drng.c` bare-metal "timestamp" mixing is inert
The embedded port mixes `time(NULL)` into the DRNG key; on the Pico's
newlib `time(NULL)` is constant (no RTC wiring), so this adds no variability.
Harmless *if* the external seed is good — which, per Finding 05, it isn't.
**Fix:** remove the misleading timestamp code or wire it to
`get_absolute_time()`; rely on the TRNG seed instead.

### 20f. Broken build line in `ethernet_setup.c`
`.mac = {…},/` — a stray `/` makes the current tree fail to compile (see
Finding 17). Whatever was being edited when this landed should be reviewed.

### 20g. Unused/dead code with sharp edges
`radio_debug_monitor()` (infinite receive loop) is commented out of the boot
path but still compiled; `Handle_Radio_Packet()` in radio.c is a second,
unused dispatcher that can drift out of sync with the real one in
`mesh_network_v1.c`; `RSA_safe_prime_check()` exists but is never called
(see Finding 04). Dead parallel implementations are where vulnerabilities
hide from review.
**Fix:** delete or `#if 0` clearly, or wire them in.

### 20h. Vendored libraries are old and unpatched
`mini-gmp.c` (2016-era GNU mini-gmp), the W5500 `socket.c`/`wizchip_conf.c`,
and FatFS are vendored snapshots with no update process. No exploitable issue
was identified in them during this review, but they receive no security fixes
as shipped.
**Fix:** record exact upstream versions/commits, and subscribe to upstream
security notices for mbedtls (which *is* used for the AEAD/hash — the one
vendored component that matters most).
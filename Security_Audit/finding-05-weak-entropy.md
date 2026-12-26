# Finding 05 — Weak cryptographic entropy: ROSC + Von Neumann + `srand()`/`rand()` seed all keys

**Severity: 15 / 20**

## Location

- `Cryptographic_Functions/Cryptographic_Functions.c`:
  - `rosc_setup()` — pushes the ROSC (ring oscillator) into "fast random"
    mode.
  - `generate_random_seed()` (line 52): reads single ROSC bits, applies a
    Von Neumann extractor, then **`srand(random); rand();`** and folds the
    (31-bit) `rand()` output into an mpz. Every 32-bit word of the seed is
    therefore ≤31 bits drawn from `rand()`, itself seeded from raw ROSC bits.
  - `generate_random_number()` — seeds the ChaCha20 DRNG *with that seed*.
- Callers that matter:
  - `node_generate_rsa_keypair()` (`mesh_network_v1.c` ~1100): RSA primes from
    `generate_random_seed(seed, 256)`.
  - `DH_Generate_Private_Number()` (`Cryptographic_Functions.c` line 357):
    DH exponents from a **128-bit** seed.
  - `Create_DH_Exchange_Packet()` (`radio.c` ~6350): the DH modulus `p` from a
    256-bit seed made this way.
- `Cryptographic_Functions/chacha20_drng.c` was modified for bare-metal: the
  "timestamp" mixed into the DRNG uses `time(NULL)`, which on the Pico is
  constant/epoch — i.e. that variability contributes nothing.

## Description

RP2040's ROSC is an *analog* oscillator: its output bits depend on process,
voltage and temperature variation. Published research (e.g. "Get your
oscillator into the loop" / ROSC-fault work, and general side-channel
literature) shows ROSC streams can be biased, and even steered by an attacker
with control over supply voltage, clock loading, or RF emission near the die.
`rand()`/`srand()` add no entropy — they are a deterministic PRNG — and throw
away the 32nd bit of every extracted word.

All long-term secrets in this project (RSA private exponent, every DH
exponent, every DH modulus) are derived from this pipeline.

## How it could be exploited

1. **Predictable RSA keys:** an attacker who can observe or influence the
   ROSC behaviour (same chip family, correlated manufacturing, or physical
   interference while a node boots and generates keys) narrows the candidate
   space dramatically; with a few candidate seeds, the RSA private exponent —
   and with it every signature the node will ever produce — is recoverable.
2. **Predictable DH exponents:** the DH private value has at most ~128 bits of
   seed entropy, and that seed's quality is the ROSC question above. An attacker
   observing `g^b mod p` on the wire (the radio is a broadcast medium) only has
   to search the seed space, not the 256-bit exponent space. A weak exponent
   means the attacker computes the shared secret directly and breaks all
   "encrypted" private letters and bewitch commands for that exchange.
3. **Weak DH moduli:** the modulus is also RNG-derived; combined with Finding
   04's missing structural checks, an attacker-influenced generator can steer
   `p` toward a weak prime.

Note that the Pico SDK's own hardware TRNG (`get_rand_32()`, used correctly
elsewhere in this codebase for AEAD nonces and PONG jitter) is *not* used for
any of the key material — the fast-but-weak oscillator path is used instead,
presumably for speed of prime generation.

## Remediation

1. Seed everything cryptographic from the RP2040 hardware TRNG
   (`get_rand_64()`, or `rand_provider_hardware` with `rand_seed()`), which the
   SDK already provides; keep ROSC only as a *supplement*, never as the sole
   source, and never pass ROSC output through `rand()`.
2. For RSA prime generation specifically, speed matters less than correctness:
   generate from TRNG, and accept the boot-time cost (you already retry up to
   16 times).
3. Mix in the chip's `pico_unique_id()` and a boot-time counter into the seed
   so two nodes never share entropy state.
4. Give DH exponents the full 256-bit (or curve-order) range from TRNG, not a
   128-bit seed.
5. Add a continuous-health check: if the TRNG or ROSC output degenerates
   (stuck bits), refuse to generate keys rather than emit weak ones.
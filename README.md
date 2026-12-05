# Treasury Project
 
GROUP: `16008286` (solo project — set in `treasury/config.py`)
 
This README gives the exact commands to run every program, every milestone,
mandatory attacks A1 and A5, and every Wireshark capture. All commands are
PowerShell; run each from the repo root with the virtualenv activated
(`.venv\Scripts\activate`).
 
## 0. Setup (once)
 
```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m unittest discover -s tests -v   # sanity check, should show 2 tests OK
```
 
## 1. Fresh start (every demo / the live evaluation)
 
```powershell
Remove-Item -Recurse -Force runtime -ErrorAction SilentlyContinue
python -m treasury.founder --t 3 --n 5
```
 
This creates: the founder's key, certificates for `server` and `M1..M5`,
each member's login secret storage, Shamir shares `s_1..s_5`, the signed
commitments, and the encrypted vault (`runtime/data/vault_commitments.json`,
`vault_ciphertext.json`). No server needs to be running for this step.
 
---
 
## Milestone 1 — Secure channel and login
 
**Terminal 1 — server:**
```powershell
python -m treasury.server
```
 
**Terminal 2 — M1 and M2 connect, log in, send signed requests:**
```powershell
python -m treasury.member --name M1
# type: spend 50 pizza
```
```powershell
# Terminal 3
python -m treasury.member --name M2
# type: spend 20 stickers
# type: ledger      <- shows both M1's and M2's accepted requests
```
 
**Non-interactive login** (also required — `--login-mode`):
```powershell
python -m treasury.member --name M1 --login-mode noninteractive --send "spend:{\"amount\":50,\"reason\":\"pizza\"}"
python -m treasury.member --name M2 --login-mode both --send "spend:{\"amount\":20,\"reason\":\"stickers\"}"
```
 
**Certificate rejection (3 cases) — run against the live server:**
```powershell
python -m treasury.badcert_demo --case other-signer
python -m treasury.badcert_demo --case other-group
python -m treasury.badcert_demo --case wrong-name
```
Each prints "REJECTED, as expected" and server.log shows the exact reason
(`certificate INVALID` / `unexpected member name`).
 
**Changed / replayed encrypted frame closes the connection:**
```powershell
python -m treasury.frame_attack_demo --case tamper
python -m treasury.frame_attack_demo --case replay
```
 
### Mandatory attack A1 — unsigned handshake
 
```powershell
# weak mode: server, Mallory's proxy, member pointed at Mallory
python -m treasury.server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake
python -m treasury.member --name M1 --port 6000 --weak unsigned-handshake
# type: spend 50 pizza
# -> mallory.log shows the login values and the request in clear
 
# secure mode: restart both WITHOUT --weak, member still pointed at Mallory's port
python -m treasury.server
python -m treasury.mallory --attack A1 --weak unsigned-handshake   # her side is always weak
python -m treasury.member --name M1 --port 6000
# -> rejected: "server did not sign the handshake, rejecting"
```
 
### Wireshark captures
 
Start Wireshark on the loopback interface, filter `tcp.port == 5050 ||
tcp.port == 6000`, before each capture below.
 
| Capture | Commands | What to point at |
|---|---|---|
| `1_plain.pcapng` | `python -m treasury.server --weak no-encryption` then `python -m treasury.member --name M1 --weak no-encryption --send "spend:{\"amount\":50,\"reason\":\"pizza\"}"` | Login `R`/`z` and the request, readable in clear after the handshake |
| `2_secure.pcapng` | Same run with no `--weak` flags | Three handshake messages in clear (your GROUP in both certs, X and Y); after that, only ciphertext with the nonce counter 0,1,2,… at the start of each frame |
| `3_A1_mitm.pcapng` | The A1 weak-mode run above | Two TCP connections (M1↔Mallory port 6000, Mallory↔server port 5050); the X that M1 sends differs from the X the server receives |
| `6_replayed_frame.pcapng` | `python -m treasury.server` then `python -m treasury.frame_attack_demo --case replay` | The repeated nonce counter on the last two client→server frames, and the connection closing right after |
 
Save each via **File → Save As** immediately after stopping that capture.
 
---
 
## Milestone 2 — The treasury key
 
(Founder setup from step 1 already created the shares and vault.)
 
**Terminal 1 — server:**
```powershell
python -m treasury.server
```
 
**Share checks (all 5 should pass):**
```powershell
python -m treasury.vault check-share --name M1
python -m treasury.vault check-share --name M2
python -m treasury.vault check-share --name M3
python -m treasury.vault check-share --name M4
python -m treasury.vault check-share --name M5
```
 
**Vault opens with M1, M3, M5:**
```powershell
python -m treasury.vault open-request --name M1
python -m treasury.vault submit-share --name M1
python -m treasury.vault submit-share --name M3
python -m treasury.vault submit-share --name M5
```
 
**Opens again with M2, M4, M5 — same file (fresh round first):**
```powershell
python -m treasury.vault open-request --name M2
python -m treasury.vault submit-share --name M2
python -m treasury.vault submit-share --name M4
python -m treasury.vault submit-share --name M5
```
Compare `runtime/data/M2/vault_opened.txt` (or any participant's) against
`runtime/data/founder/vault_plaintext_original.txt` — identical.
 
**Two members cannot open it:**
```powershell
python -m treasury.vault open-request --name M1
python -m treasury.vault submit-share --name M1
python -m treasury.vault submit-share --name M2
python -m treasury.vault get-result --name M3
# -> "vault is not open yet"
```
 
**After setup, s exists nowhere:** founder.log shows the line *"erased s,
a_1.., u, r — never written to disk, no longer held by any running
program"*; `runtime/data/` contains no file with `s` or `a_1`/`a_2` in it
(only `share.json` per member, which holds `s_i`, never `s`).
 
**Other t, n given by the examiner:**
```powershell
Remove-Item -Recurse -Force runtime
python -m treasury.founder --t 2 --n 4
python -m treasury.server
python -m treasury.vault open-request --name M1
python -m treasury.vault submit-share --name M1
python -m treasury.vault submit-share --name M2   # opens with only 2 of 4
```
 
### Mandatory attack A5 — cheating member
 
**Secure mode** (M3 cheats, gets rejected, vault opens with a substitute):
```powershell
python -m treasury.vault open-request --name M1
python -m treasury.vault submit-share --name M1
python -m treasury.vault submit-share --name M3 --cheat
python -m treasury.vault submit-share --name M2
python -m treasury.vault submit-share --name M4
# -> M3: "proof failed"; vault opens using members [1, 2, 4]
```
 
**Weak mode** (restart server first):
```powershell
python -m treasury.server --weak no-proof
python -m treasury.vault open-request --name M1
python -m treasury.vault submit-share --name M1
python -m treasury.vault submit-share --name M3 --cheat
python -m treasury.vault submit-share --name M5
# -> all 3 "accepted"; combine fails: "AES-GCM decryption FAILED -- vault NOT opened"
```
server.log for the weak run shows no way to tell which of the 3 was bad —
all logged identically as "accepted".
 
---
 
## Milestone 3 — Private spending vote
 
**Terminal 1 — server:**
```powershell
python -m treasury.server
```
 
**Five members vote, total is correct:**
```powershell
python -m treasury.ballot open-vote --name M1 --amount 50 --reason "pizza for the club"
python -m treasury.ballot cast --name M1 --vote yes
python -m treasury.ballot cast --name M2 --vote yes
python -m treasury.ballot cast --name M3 --vote no
python -m treasury.ballot cast --name M4 --vote yes
python -m treasury.ballot cast --name M5 --vote no
python -m treasury.ballot decrypt-share --name M1
python -m treasury.ballot decrypt-share --name M2
python -m treasury.ballot decrypt-share --name M4
# -> VOTE #1 CLOSED: 3 yes / 2 no (need 3 yes) -- PASSED
python -m treasury.ballot get-result --name M1
# -> same answer, retrievable by anyone
```
 
**Server's log contains no vote in the clear:** check `server.log` — every
`ballot from M...` line shows only "signature OK, accepted (k/n cast)",
never the vote value; only the final aggregate total appears, once, after
decryption.
 
We did not implement bonus attack A7 (unsigned ballots), per project scope.
 
---
 
## Quick command reference
 
| Program | Purpose |
|---|---|
| `treasury.founder --t T --n N` | One-shot setup: identities, shares, vault. No server needed. |
| `treasury.server [--weak X]` | Long-running server. `--weak`: `unsigned-handshake`, `no-encryption`, `no-proof` |
| `treasury.member --name Mi [--weak X] [--login-mode M]` | Handshake, login, signed requests, REPL (`spend`, `raw`, `ledger`) |
| `treasury.mallory --attack A1 --weak unsigned-handshake` | A1 MITM proxy |
| `treasury.badcert_demo --case C` | `other-signer` / `other-group` / `wrong-name` |
| `treasury.frame_attack_demo --case C` | `tamper` / `replay` |
| `treasury.vault {check-share,open-request,submit-share,get-result} --name Mi` | Milestone 2 CLI |
| `treasury.ballot {open-vote,get-state,cast,decrypt-share,get-result} --name Mi` | Milestone 3 CLI |
 

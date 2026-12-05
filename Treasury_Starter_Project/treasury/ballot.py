"""Milestone 3 member-facing CLI: open a vote on a signed spending
request, cast a signed encrypted ballot, and contribute a decryption
share for the aggregate so t members together learn only the total yes
count -- never an individual vote.

    python -m treasury.ballot open-vote     --name M1 --amount 50 --reason "pizza for the club"
    python -m treasury.ballot get-state     --name M1
    python -m treasury.ballot cast          --name M1 --vote yes
    python -m treasury.ballot decrypt-share --name M1
    python -m treasury.ballot get-result    --name M1
"""
import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .config import DATA_DIR, GROUP, HOST, SERVER_PORT, validate_group
from .dhgroup import G, P, Q
from .encoding import canonical_json
from .identity import load_identity
from .logging_utils import get_logger
from .member import connect_and_handshake, do_register_and_login, send_request
from .secure_io import recv_app, send_app
from .vault import fetch_commitments
from .vault_crypto import generate_decryption_share, verification_key
from .voting import ballot_transcript, encrypt_vote


def _hex(n: int) -> str:
    return format(n, "x")


def _member_index(name: str) -> int:
    return int(name[1:])


def _share_path(name: str) -> Path:
    return Path(DATA_DIR) / name / "share.json"


def load_own_share(name: str) -> int:
    data = json.loads(_share_path(name).read_text(encoding="utf-8"))
    return int(data["s_i"], 16)


def fetch_vote_state(sock, channel):
    send_app(sock, channel, {"type": "get-vote-state"})
    reply = recv_app(sock, channel)
    if not reply or not reply.get("ok"):
        raise SystemExit(f"no vote is open: {reply}")
    return reply


def cmd_open_vote(identity, sock, channel, log, amount: int, reason: str) -> None:
    send_request(sock, channel, identity, "open-vote",
                 {"amount": amount, "reason": reason}, log)
    send_app(sock, channel, {"type": "get-vote-state"})
    state = recv_app(sock, channel)
    if state and state.get("ok"):
        print(f"vote #{state['vote_number']} opened: amount={state['amount']} "
              f"reason={state['reason']!r} -- need {state['t']} decryption shares "
              f"of {state['n']} to close")
    else:
        print("could not open vote:", state)


def cmd_get_state(identity, sock, channel, log) -> None:
    send_app(sock, channel, {"type": "get-vote-state"})
    state = recv_app(sock, channel)
    print(json.dumps(state, indent=2))


def cmd_cast(identity, sock, channel, log, vote_str: str) -> None:
    vote = 1 if vote_str.lower() in ("yes", "y", "1") else 0
    Cs = fetch_commitments(sock, channel, identity, log)
    h = Cs[0]  # C_0 = g^s is the vault public key
    state = fetch_vote_state(sock, channel)
    vote_number = state["vote_number"]
    _r, c1, c2 = encrypt_vote(vote, h, P, Q, G)
    transcript = ballot_transcript(GROUP, identity.name, vote_number, c1, c2)
    sig = identity.private_key.sign(canonical_json(transcript), ec.ECDSA(hashes.SHA256()))
    send_app(sock, channel, {"type": "ballot", "vote_number": vote_number,
                             "c1": _hex(c1), "c2": _hex(c2), "sig": sig.hex()})
    result = recv_app(sock, channel)
    log.info("ballot result: %s", result)
    if result and result.get("ok"):
        print(f"ballot accepted on vote #{vote_number} "
              f"({result['ballots_count']}/{result['n']} cast)")
    else:
        print("ballot REJECTED:", result.get("error") if result else "(no reply)")


def cmd_decrypt_share(identity, sock, channel, log) -> None:
    Cs = fetch_commitments(sock, channel, identity, log)
    state = fetch_vote_state(sock, channel)
    if not state.get("aggregate_ready"):
        print(f"cannot decrypt yet: {state['ballots_count']}/{state['n']} ballots in")
        return
    i = _member_index(identity.name)
    s_i = load_own_share(identity.name)
    h_i = verification_key(Cs, i, P)
    C1 = int(state["C1"], 16)
    proof = generate_decryption_share(i, s_i, C1, h_i, P, Q, G)
    send_app(sock, channel, {"type": "vote-share", "vote_number": state["vote_number"],
                             "d": _hex(proof["d"]),
                             "T1": _hex(proof["T1"]), "T2": _hex(proof["T2"]),
                             "e": _hex(proof["e"]), "z": _hex(proof["z"])})
    result = recv_app(sock, channel)
    log.info("vote-share result: %s", result)
    if result and result.get("opened"):
        _print_vote_result(result)
    elif result and result.get("ok"):
        print(f"decryption share accepted ({result['shares_count']}/{result['t']} so far)")
    else:
        print("decryption share REJECTED:", result.get("error") if result else "(no reply)")


def cmd_get_result(identity, sock, channel, log) -> None:
    send_app(sock, channel, {"type": "get-vote-result"})
    result = recv_app(sock, channel)
    if result and result.get("ok"):
        if result.get("opened"):
            _print_vote_result(result)
        else:
            print(f"vote #{result['vote_number']} open: "
                  f"{result['ballots_count']}/{result['n']} ballots, "
                  f"{result['shares_count']}/{result['t']} decryption shares")
    else:
        print("could not fetch result:", result)


def _print_vote_result(result: dict) -> None:
    yes = result["total_yes"]
    n = result["n"]
    outcome = "PASSED" if result["passed"] else "FAILED"
    print(f"VOTE #{result['vote_number']} CLOSED: {yes} yes / {n - yes} no "
          f"(need {result['t']} yes) -- {outcome}")
    print(f"  decrypted by members {result['decrypt_members']}; "
          f"individual votes never revealed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["open-vote", "get-state", "cast",
                                            "decrypt-share", "get-result"])
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--login-mode", choices=["interactive", "noninteractive", "both"],
                        default="interactive")
    parser.add_argument("--amount", type=int, default=0, help="open-vote only")
    parser.add_argument("--reason", default="", help="open-vote only")
    parser.add_argument("--vote", default="yes", choices=["yes", "no"],
                        help="cast only")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    identity = load_identity(args.name)

    sock, channel = connect_and_handshake(args.host, args.port, identity, None, log)
    try:
        if not do_register_and_login(sock, channel, identity, log, login_mode=args.login_mode):
            raise SystemExit("login failed")
        if args.action == "open-vote":
            cmd_open_vote(identity, sock, channel, log, args.amount, args.reason)
        elif args.action == "get-state":
            cmd_get_state(identity, sock, channel, log)
        elif args.action == "cast":
            cmd_cast(identity, sock, channel, log, args.vote)
        elif args.action == "decrypt-share":
            cmd_decrypt_share(identity, sock, channel, log)
        elif args.action == "get-result":
            cmd_get_result(identity, sock, channel, log)
    finally:
        sock.close()


if __name__ == "__main__":
    main()
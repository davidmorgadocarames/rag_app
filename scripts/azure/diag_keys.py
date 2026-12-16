"""11.1 key diagnosis (T11.1.3): can the running app unwrap its users' data keys?

Runs INSIDE the backend (the Azure replica through `az containerapp exec`, or a local
throwaway copy), reading settings and the database exactly as the app does
(`rag_app.config.get_settings`, `rag_app.db.session.make_engine`, `rag_app.crypto.unwrap_key`),
in a read-only transaction. It prints ONLY these four lines — no key, email, id, host or
exception message:

    N: <user_keys rows>
    OK: <unwrapped with DATA_MASTER_KEY>
    KO: <InvalidToken or any other unwrap failure>
    DATA_MASTER_KEY valid Fernet: OK|KO|unknown

(T15.2.5, 2026-11-29: the original fifth line, `JWT_SECRET length >= 32: OK|KO|unknown`, is
removed along with the setting itself — `rag_app.config.Settings` no longer has a
``jwt_secret`` field to check. Historical runs of this tool that DID print that line are
unchanged history, see `docs/adr/adr_phase11_stability.md`.)

A failure prints "error (<exception class>)" in place of a value (never the message, which
may echo a setting); when the settings cannot even be loaded, the remaining check prints
"unknown" (not evaluated), never KO. Classification (the project plan's 11.1), with the
db-tunnel counts: users gone → (a) data gone; KO > 0 → (b) unreadable, key changed; N > 0
and KO = 0 → (c) session only.

`scripts/azure/exec_oneliner.py` wraps this file into a single `python -c …` argument for
`az containerapp exec --command`.
"""


def _diag() -> list[str]:
    def err(exc: BaseException) -> str:
        return f"error ({type(exc).__name__})"

    try:
        from cryptography.fernet import Fernet
        from sqlalchemy import text

        from rag_app.config import get_settings
        from rag_app.crypto import unwrap_key
        from rag_app.db.session import make_engine

        settings = get_settings()
    except Exception as exc:  # noqa: BLE001 - only the class name is printed
        # Nothing could be evaluated: "unknown", not KO (a KO means a checked failure, DA-D-9).
        return [
            f"N: {err(exc)}",
            "OK: -",
            "KO: -",
            "DATA_MASTER_KEY valid Fernet: unknown",
        ]

    try:
        Fernet(settings.data_master_key.encode())
        master = "OK"
    except Exception:  # noqa: BLE001
        master = "KO"

    try:
        engine = make_engine()
        with engine.connect().execution_options(postgresql_readonly=True) as conn:
            wrapped = [
                row[0]
                for row in conn.execute(text("SELECT wrapped_key FROM user_keys"))
            ]
        engine.dispose()
    except Exception as exc:  # noqa: BLE001
        e = err(exc)
        return [
            f"N: {e}",
            f"OK: {e}",
            f"KO: {e}",
            f"DATA_MASTER_KEY valid Fernet: {master}",
        ]

    ok = ko = 0
    for blob in wrapped:
        try:
            unwrap_key(bytes(blob))
            ok += 1
        except Exception:  # noqa: BLE001 - InvalidToken, or an unusable master key
            ko += 1
    return [
        f"N: {len(wrapped)}",
        f"OK: {ok}",
        f"KO: {ko}",
        f"DATA_MASTER_KEY valid Fernet: {master}",
    ]


print("\n".join(_diag()))

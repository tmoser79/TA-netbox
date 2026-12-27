"""Resolve a UCC account on the same Splunk tier as the input."""

from netbox_ta.client import normalize_base_url
from netbox_ta.credentials import APP_NAME, CredentialError


def http_enabled(value) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def load_account(session_key: str, account_name: str) -> tuple[str, str]:
    if not session_key or not account_name:
        raise CredentialError("A local Splunk session and a NetBox account are required")
    # Keep --scheme and external validation independent of the Splunk runtime.
    import import_declare_test  # noqa: F401
    from solnlib.conf_manager import ConfManager

    conf = "ta-netbox_account"
    try:
        manager = ConfManager(
            session_key, APP_NAME,
            realm=f"__REST_CREDENTIAL__#{APP_NAME}#configs/conf-{conf}",
        )
        account = manager.get_conf(conf).get(account_name)
        url = normalize_base_url(account["netbox_url"], allow_http=http_enabled(account.get("allow_http")))
        token = account["api_token"]
        if not token or token == "******" or token.startswith("$1$"):
            raise ValueError("Missing or unavailable API token")
    except Exception:
        raise CredentialError("Cannot load NetBox account. Check Configuration > Account on the collector.") from None
    return url, token

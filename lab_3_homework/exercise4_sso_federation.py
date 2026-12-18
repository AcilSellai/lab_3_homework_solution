"""Exercise 4: Single Sign-On (SSO) and Identity Federation."""

import secrets
import time


# ---------------- Part A: Scenario identification --------------------------

# User: Alice
# Identity Provider (IdP): University A
# Service Providers (SPs): Moodle and Library Portal


# ---------------- Part B: Local SSO simulation -----------------------------

accounts = {
    "alice": "password123"  # Fictitious credentials for this lab only.
}

sessions = {}


def idp_authenticate(username, password, session_lifetime=60):
    """Authenticate a user and issue a simulated session token."""
    if accounts.get(username) != password:
        print("Authentication failed.")
        return None

    token = secrets.token_urlsafe(24)
    sessions[token] = {
        "username": username,
        "expires": time.time() + session_lifetime
    }
    print("Authentication successful. Session created.")
    return token


def verify_session(token):
    """Validate that a session exists and has not expired."""
    if not token or token not in sessions:
        return False

    if time.time() >= sessions[token]["expires"]:
        del sessions[token]
        return False

    return True


def moodle_access(token):
    if verify_session(token):
        print("Moodle: Access granted.")
        return True

    print("Moodle: Access denied.")
    return False


def library_access(token):
    if verify_session(token):
        print("Library Portal: Access granted.")
        return True

    print("Library Portal: Access denied.")
    return False


# ---------------- Part C: Identity federation ------------------------------

TRUSTED_ISSUERS = {"University A"}
SERVICE_AUDIENCE = "University B Library"


def create_assertion(user_id, issuer, audience, expiration):
    """Create a simplified identity assertion for demonstration."""
    return {
        "user_id": user_id,
        "issuer": issuer,
        "audience": audience,
        "expiration": expiration
    }


def validate_assertion(assertion):
    """Validate issuer, audience and expiration before accepting assertion."""
    required_fields = {"user_id", "issuer", "audience", "expiration"}

    if not isinstance(assertion, dict) or not required_fields.issubset(assertion):
        return False

    if assertion["issuer"] not in TRUSTED_ISSUERS:
        return False

    if assertion["audience"] != SERVICE_AUDIENCE:
        return False

    if time.time() >= assertion["expiration"]:
        return False

    return True


# ---------------- Demonstration / test cases -------------------------------

if __name__ == "__main__":
    print("=== LOCAL SSO TEST ===")
    token = idp_authenticate("alice", "password123")

    if token:
        moodle_access(token)
        library_access(token)

    print("\\nInvalid token:")
    moodle_access("invalid_token")

    print("\\nMissing token:")
    library_access(None)

    print("\\nExpired token:")
    expired_token = secrets.token_urlsafe(24)
    sessions[expired_token] = {
        "username": "alice",
        "expires": time.time() - 10
    }
    moodle_access(expired_token)

    print("\\n=== IDENTITY FEDERATION TESTS ===")

    valid_assertion = create_assertion(
        "Alice", "University A", "University B Library", time.time() + 300
    )
    print("Valid assertion:", validate_assertion(valid_assertion))

    unknown_issuer = create_assertion(
        "Alice", "Unknown University", "University B Library", time.time() + 300
    )
    print("Unknown issuer:", validate_assertion(unknown_issuer))

    wrong_audience = create_assertion(
        "Alice", "University A", "University B Moodle", time.time() + 300
    )
    print("Incorrect audience:", validate_assertion(wrong_audience))

    expired_assertion = create_assertion(
        "Alice", "University A", "University B Library", time.time() - 100
    )
    print("Expired assertion:", validate_assertion(expired_assertion))

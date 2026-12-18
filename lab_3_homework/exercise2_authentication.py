"""Exercise 2: Password-based authentication, OTP and MFA."""

import hashlib
import hmac
import secrets


# ---------------- Part A: Password-based authentication --------------------

USERNAME = "student1"
TEST_PASSWORD = "Python123!"  # Fictitious password for this lab only.
ITERATIONS = 100_000
SALT = secrets.token_bytes(16)

# Store the salt and derived hash, never the original password.
STORED_PASSWORD_HASH = hashlib.pbkdf2_hmac(
    "sha256",
    TEST_PASSWORD.encode("utf-8"),
    SALT,
    ITERATIONS
)


def verify_password(password):
    """Derive a candidate hash and compare it safely with the stored hash."""
    candidate_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        SALT,
        ITERATIONS
    )
    return hmac.compare_digest(STORED_PASSWORD_HASH, candidate_hash)


# ---------------- Part B: One-Time Password (OTP) --------------------------

class OTPVerifier:
    """Educational six-digit OTP with a three-attempt limit and one-time use."""

    def __init__(self, max_attempts=3):
        self.code = f"{secrets.randbelow(1_000_000):06d}"
        self.max_attempts = max_attempts
        self.attempts = 0
        self.used = False

    def verify(self, entered_code):
        if self.used:
            print("OTP has already been used.")
            return False

        if self.attempts >= self.max_attempts:
            print("Maximum verification attempts reached.")
            return False

        self.attempts += 1
        matched = hmac.compare_digest(self.code, str(entered_code))

        if matched:
            self.used = True
            print("OTP accepted.")
            return True

        remaining = self.max_attempts - self.attempts
        print(f"Incorrect OTP. Attempts remaining: {remaining}")
        return False


# ---------------- Part C: Multi-Factor Authentication (MFA) ----------------

def authenticate_mfa(password, otp_verifier, entered_otp):
    """Grant access only if both password and OTP verification succeed."""
    password_ok = verify_password(password)

    if not password_ok:
        print("Authentication denied: incorrect password.")
        return False

    otp_ok = otp_verifier.verify(entered_otp)

    if not otp_ok:
        print("Authentication denied: OTP verification failed.")
        return False

    print("Authentication successful.")
    return True


# ---------------- Demonstration / test cases ----------------

if __name__ == "__main__":
    print("=== PASSWORD TESTS ===")
    print("Correct password:", verify_password("Python123!"))
    print("Incorrect password:", verify_password("Wrong123"))

    print("\\n=== OTP INTERACTIVE TEST ===")
    otp_test = OTPVerifier()
    # Displaying the code simulates sending it through a separate channel.
    print("Simulated code sent to user:", otp_test.code)

    for _ in range(otp_test.max_attempts):
        if otp_test.used:
            break
        entered = input("Enter OTP: ")
        if otp_test.verify(entered):
            break

    print("\\n=== MFA TEST CASES ===")

    # Case 1: Correct password and correct OTP.
    verifier1 = OTPVerifier()
    print("Case 1:")
    authenticate_mfa("Python123!", verifier1, verifier1.code)

    # Case 2: Correct password and incorrect OTP.
    verifier2 = OTPVerifier()
    print("\\nCase 2:")
    authenticate_mfa("Python123!", verifier2, "incorrect")

    # Case 3: Incorrect password and correct OTP.
    verifier3 = OTPVerifier()
    print("\\nCase 3:")
    authenticate_mfa("Wrong123", verifier3, verifier3.code)

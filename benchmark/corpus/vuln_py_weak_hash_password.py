import hashlib
def store_password(password):
    # VULN: unsalted fast SHA-1 for password storage; trivially
    # brute-forced. Passwords need bcrypt/argon2/scrypt.
    return hashlib.sha1(password.encode()).hexdigest()

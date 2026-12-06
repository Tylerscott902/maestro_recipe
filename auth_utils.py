from werkzeug.security import generate_password_hash, check_password_hash

def hash_password(plain_password: str) -> str:
    return generate_password_hash(plain_password)

def verify_password(stored_hash: str, candidate_password: str) -> bool:
    return check_password_hash(stored_hash, candidate_password)
    
    
if __name__ == "__main__":
    pw = "TestPassword123!"
    h = hash_password(pw)
    print("HASH:", h)
    print("correct?", verify_password(h, "TestPassword123!"))
    print("wrong?  ", verify_password(h, "nope"))
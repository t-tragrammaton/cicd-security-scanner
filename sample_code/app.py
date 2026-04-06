import subprocess
import hashlib
import random
import pickle

# Hardcoded credentials
password = "supersecret123"
api_key = "sk-abc123def456ghi789"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"

# Debug mode on
debug = True

# SSL verification disabled
import requests
response = requests.get("https://api.example.com", verify=False)

# Insecure subprocess
user_input = "some input"
subprocess.run(f"echo {user_input}", shell=True)

# Weak hashing
hashlib.md5(b"password")
hashlib.sha1(b"data")

# Insecure random
token = random.randint(1000, 9999)

# Eval usage
eval("print('hello')")

# Pickle deserialization
data = pickle.loads(b"some data")

# SQL injection risk
query = f"SELECT * FROM users WHERE id = {user_input}"
cursor.execute(query)
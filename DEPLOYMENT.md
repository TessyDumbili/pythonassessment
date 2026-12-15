# Deployment Guide
For Trinity University Student Support Management System.

How to setup and run application.
## Required

- Python 3.11 or newer
- Git
- Access to a server for production

**1. Access the code**

clone repository.

```
git clone https://github.com/TessyDumbili/pythonassessment
```

**2. Create and activate a virtual environment**

Windows PowerShell:

```
python -m venv venv
venv\Scripts\Activate.ps1
```

Linux/macOS:
```
python3 -m venv venv
source venv/bin/activate
```


**3. Install dependencies**

```
pip install -r requirements.txt
```


**4. Create the environment file**

first, copy .env.example to .env then generate the keys and paste it in .env.

```
python -c "import secrets; print(secrets.token_hex(32))"
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
python -c "import secrets; print(secrets.token_urlsafe(32))"
```
**first value --> SECRET_KEY**

**second value --> 
FIELD_ENCRYPTION_KEY**

**third value --> INITIAL_ADMIN_SETUP_SECRET**

**5. Create the database**

```
flask --app run.py init-db
```

**6. Start the application**

```
python run.py
``` 

**7.To run tests and security checks**

```
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test*.py" -v
```


## Production Notes
The built-in Flask server is suitable for development only. For production, use HTTPS and a dedicated WSGI server behind a reverse proxy. :

**1. Set the environment variables securely on the server rather than in a file. Set SESSION_COOKIE_SECURE to 1 so the session cookie is only sent over HTTPS.**


**2. Install waitress, run it behind a reverse proxy such as Nginx  and terminate HTTPS there with a valid certificate. Only expose the HTTPS port.**

```
pip install waitress
waitress-serve --port=8000 "app:create_app()"
```


**3. Secure the database files. Store them outside the web root, restrict file permissions to the application user, and back up the databsase regularly.**

**4. Protect the keys. SECRET_KEY, FIELD_ENCRYPTION_KEY and INITIAL_ADMIN_SETUP_SECRET  should come from a secrets manager or a protected environment, never from source control. Losing FIELD_ENCRYPTION_KEY makes the encrypted fields unreadable, so it must be backed up safely and stored seperately from the database backup.**


## Secure configuration checklist

| Item | Setting |
|---|---|
| HTTPS | Use a reverse proxy with a valid certificate |
| Secure cookie | Set SESSION_COOKIE_SECURE to 1 |
| Secret key | Strong random value from the environment |
| Encryption key | Keep FIELD_ENCRYPTION_KEY in a secrets manager and backed up |
| Database | outside the web roots, restrict permissions, backed up|
| Debug mode | Keep off in production |
| Dependencies | Update regularly and scan for known vulnerabilities |


## MAINTENANCE
- Update dependencies regularly.
- Review the audit log for any unusual activity.
- Test backups by restoring them occasionally.
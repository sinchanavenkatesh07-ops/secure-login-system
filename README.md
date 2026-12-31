
# Secure Login System with Attack Prevention

## Project Overview
A secure authentication system developed using Python, Flask and SQLite. It protects user accounts against common authentication attacks.

## Features
- User registration and login
- Password hashing using Scrypt
- Brute-force attack prevention
- Temporary account lockout after 5 failed attempts
- SQL injection prevention using parameterized queries
- CSRF protection
- Secure session management
- HTTP security headers

## Technologies Used
- Python
- Flask
- SQLite
- HTML
- CSS

## Installation

1. Clone the repository:
   git clone https://github.com/sinchanavenkatesh07-ops/secure-login-system.git

2. Navigate into the project:
   cd secure-login-system

3. Install dependencies:
   pip install -r requirements.txt

4. Run the application:
   python app.py

5. Open in your browser:
   http://127.0.0.1:5001

## Security Note
This project is developed for educational purposes.
It is a local demonstration and requires additional
hardening before production deployment.

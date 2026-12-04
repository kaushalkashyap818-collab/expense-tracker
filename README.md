# Expense Tracker

A Flask web app to record daily expenses, categorize them, and view monthly summaries with charts.

## Features
- Register / log in (passwords hashed with Werkzeug)
- Add, edit, delete expenses (users only see their own data)
- Category breakdown (doughnut) and 6-month trend (bar) using Chart.js
- Month filter, server-side input validation, CSRF protection

## Run locally
```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py                   # open http://127.0.0.1:5000
```
Set a real secret key before deploying: `export SECRET_KEY="long-random-string"`

## Tech
Python, Flask, SQLite, Jinja2, HTML, CSS, JavaScript, Chart.js

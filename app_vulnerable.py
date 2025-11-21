# app_vulnerable.py

from flask import Flask, request, render_template, redirect, url_for
from pymongo import MongoClient
import json
from bson import json_util

app = Flask(__name__)
client = MongoClient('mongodb://localhost:27017/')
db = client.user_database

# Clear and add a user for testing
if 'users' in db.list_collection_names():
    db.users.drop()
db.users.insert_one({'username': 'admin', 'password': 'password123'})

@app.route('/')
def home():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        query = None
        
        # --- START OF THE FIX ---
        # This block allows the app to accept JSON for the attack
        try:
            data = request.get_json()
            if data:
                query = data  # Use JSON data if present
        except Exception as e:
            # Not JSON, will proceed to check form data
            print(f"Not JSON data: {e}")
            pass

        # If it wasn't JSON, it must be from the browser form
        if query is None:
            try:
                query = {
                    'username': request.form['username'],
                    'password': request.form['password']
                }
            except KeyError:
                # This handles if neither JSON nor form data is correct
                return render_template('login.html', error='Invalid request format.')
        # --- END OF THE FIX ---

        # VULNERABLE PART: The query is used directly
        print(f"Executing vulnerable query: {query}")
        
        user = db.users.find_one(query)

        if user:
            # Use .get() for safety in case 'username' isn't in the returned doc
            return render_template('welcome.html', username=user.get('username'))
        else:
            return render_template('login.html', error='Invalid credentials')

    return render_template('login.html')

if __name__ == '__main__':
    app.run(debug=True, port=5000)
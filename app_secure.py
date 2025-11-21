# app_secure.py

from flask import Flask, request, render_template, redirect, url_for, jsonify
from pymongo import MongoClient
import json
from bson import json_util
from blockchain import Blockchain

app = Flask(__name__)
client = MongoClient('mongodb://localhost:27017/')
db = client.user_database

# Instantiate our Blockchain
blockchain = Blockchain()

# Ensure the user exists
if 'users' not in db.list_collection_names() or db.users.count_documents({}) == 0:
    if 'users' in db.list_collection_names():
        db.users.drop()
    db.users.insert_one({'username': 'admin', 'password': 'password123'})

def is_query_safe(query_data):
    """
    A simple validator to check for NoSQL injection patterns.
    It checks if any value in the query dictionary is itself a dictionary,
    which is characteristic of operator injection like {"$ne": "..."}.
    """
    if not isinstance(query_data, dict):
        return False
    for key, value in query_data.items():
        if isinstance(value, dict):
            # Found a nested dictionary, which is a potential injection attack
            return False
    return True

@app.route('/')
def home():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        query_data = None
        try:
            # Check if request is JSON for programmatic attacks
            query_data = request.get_json()
            if not query_data: # If JSON is empty, fall back to form
                query_data = {
                    'username': request.form['username'],
                    'password': request.form['password']
                }
        except:
            # Fallback for standard browser form submission
            try:
                query_data = {
                    'username': request.form['username'],
                    'password': request.form['password']
                }
            except KeyError:
                 return render_template('login.html', error='Invalid request.')

        query_string_for_log = json.dumps(query_data, default=str)
        
        # --- SECURITY CHECK ---
        if is_query_safe(query_data):
            blockchain.new_transaction(query_string=query_string_for_log, is_safe=True)
            print(f"Executing SAFE query: {query_data}")
            user = db.users.find_one(query_data)
            
            if user:
                return render_template('welcome.html', username=user['username'])
            else:
                return render_template('login.html', error='Invalid credentials')
        else:
            # --- ATTACK DETECTED ---
            blockchain.new_transaction(query_string=query_string_for_log, is_safe=False)
            print(f"BLOCKED potential injection attack: {query_data}")
            blockchain.new_block(proof=123, previous_hash=blockchain.hash(blockchain.last_block))
            return render_template('login.html', error='Blocked suspicious login attempt.')

    return render_template('login.html')

@app.route('/chain', methods=['GET'])
def full_chain():
    response = {
        'chain': blockchain.chain,
        'length': len(blockchain.chain),
    }
    return jsonify(json.loads(json_util.dumps(response))), 200

if __name__ == '__main__':
    app.run(debug=True, port=5001) # Run on a different port
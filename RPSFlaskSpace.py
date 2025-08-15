import bcrypt
from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_mysqldb import MySQL
import uuid

app = Flask(__name__)
CORS(app)

# MySQL 配置
app.config['MYSQL_HOST'] = '127.0.0.1'
app.config['MYSQL_USER'] = 'root'
app.config['MYSQL_PASSWORD'] = 'ray.huang.2006'
app.config['MYSQL_DB'] = 'RPSFlaskdb'

mysql = MySQL(app)

# 註冊 API
@app.route('/register', methods=['POST'])
def register():
    data = request.json
    name = data.get('name')
    email = data.get('email')
    password = data.get('password')

    if not name or not email or not password:
        return jsonify({"success": "false", "message": "Missing fields"}), 400

    cursor = mysql.connection.cursor()
    cursor.execute("SELECT email FROM users WHERE email = %s", (email,))
    if cursor.fetchone():
        return jsonify({"success": "false", "message": "Email already registered"}), 409

    # 密碼加密
    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
    unique_id = str(uuid.uuid4())[:8]
    # 插入新用戶
    cursor.execute(
        "INSERT INTO users (unique_id, name, email, password) VALUES (%s, %s, %s, %s)",
        (unique_id, name, email, hashed_password.decode('utf-8')),
    )
    mysql.connection.commit()
    cursor.close()

    return jsonify({"success": "true", "message": "Registration successful!", "unique_id": unique_id})

# 登入 API
@app.route('/login', methods=['POST'])
def login():
    data = request.json
    email = data.get('email')
    password = data.get('password')

    if not email or not password:
        return jsonify({"success": "false", "message": "Missing email or password"}), 400

    cursor = mysql.connection.cursor()
    cursor.execute("SELECT unique_id, password FROM users WHERE email = %s", (email,))
    user = cursor.fetchone()

    if user:
        unique_id, hashed_password = user
        # 驗證密碼
        if bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8')):
            return jsonify({"success": "true", "message": "Login successful!", "unique_id": unique_id})
        else:
            return jsonify({"success": "false", "message": "Invalid password"}), 401
    else:
        return jsonify({"success": "false", "message": "User not found"}), 404

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=4091)
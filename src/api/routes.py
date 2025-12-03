from flask import request, jsonify, Blueprint
import secrets
from werkzeug.security import generate_password_hash
from api.models import db, User
import os
from flask_mail import Message
from api.extensions import mail
from itsdangerous import URLSafeTimedSerializer
import re

api = Blueprint('api', __name__)

reset_tokens = {}
url_front = os.getenv("VITE_FRONTEND_URL")


@api.route('/forgot-password', methods=['POST'])
def forgot_password():
    data = request.get_json()
    email = data.get('email')
    
    if not email:
        return jsonify({"msg": "Falta correo"}), 400

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"msg": "Usuario no encontrado"}), 404

    serializer = URLSafeTimedSerializer(os.getenv("MAIL_PASSWORD"))
    token = serializer.dumps(email, salt="password-reset")

    reset_link = f"{url_front}/resetPassword/{token}"

    msg = Message(
        'Recupera contraseña',
        html=f"<p> Da click <a href='{reset_link}'>Aqui</a> para recuperar tu contraseña. </p>",
        recipients=[email],
        sender='taskflowproyect@gmail.com'
    )

    print("=========================================")
    print(f" LINK DE RECUPERACIÓN: {reset_link} ")
    print("=========================================")

    return jsonify({"msg": "Correo enviado (simulado check logs)"}), 200


@api.route('/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json()
    token = data.get('token')
    new_password = data.get('new_password')

    if not token or not new_password:
        return jsonify({"msg": "Falta token o contraseña"}), 400

    serializer = URLSafeTimedSerializer(os.getenv("MAIL_PASSWORD"))

    try:
        email = serializer.loads(token, salt="password-reset", max_age=3600)
    except Exception as e:
        return jsonify({"msg": "Token inválido o expirado"}), 400

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"msg": "Usuario no encontrado"}), 404
        
    hashed_password = generate_password_hash(new_password)
    user.password = hashed_password
    db.session.commit()

    return jsonify({"msg": "Contraseña cambiada correctamente"}), 200
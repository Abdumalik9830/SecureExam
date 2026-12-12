
from app import app, db, User
from werkzeug.security import generate_password_hash
from getpass import getpass

with app.app_context():
    print("\n===== SECUREEXAM ADMIN YARATISH =====")

    username = input("Admin loginini kiriting: ").strip()

    if len(username) < 3:
        print("Xatolik: Login kamida 3 ta belgidan iborat bo'lishi kerak.")
    elif User.query.filter_by(username=username).first():
        print("Bu login allaqachon mavjud!")
    else:
        password = getpass("Admin parolini kiriting: ")
        confirm = getpass("Parolni qayta kiriting: ")

        if len(password) < 12:
            print("Parol kamida 12 ta belgidan iborat bo'lishi kerak.")
        elif password != confirm:
            print("Parollar bir xil emas!")
        else:
            admin = User(
                username=username,
                password=generate_password_hash(password),
                role="admin"
            )

            db.session.add(admin)
            db.session.commit()

            print("\nAdministrator muvaffaqiyatli yaratildi!")
            print("Endi tizimga admin sifatida kirishingiz mumkin.")

from app import app, db, User

with app.app_context():
    if not User.query.filter_by(username='admin').first():
        user = User(username='admin', password='admin', role='admin')
        db.session.add(user)
        db.session.commit()
        print("Admin user created: admin / admin")
    else:
        print("Admin user already exists.") 
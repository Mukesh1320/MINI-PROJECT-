from app import app, db, User
import datetime

def setup_admin():
    with app.app_context():
        # Create database tables
        db.create_all()
        
        # Check if admin user already exists
        admin_user = User.query.filter_by(username='admin').first()
        if not admin_user:
            # Create default admin user
            admin_user = User(
                username='admin',
                password='admin123',
                email='admin@siem.local',
                role='admin',
                created_at=datetime.datetime.utcnow(),
                is_active=True
            )
            db.session.add(admin_user)
            db.session.commit()
            print("✅ Admin user created successfully!")
            print("Username: admin")
            print("Password: admin123")
        else:
            print("✅ Admin user already exists!")
        
        # Create a test user
        test_user = User.query.filter_by(username='user').first()
        if not test_user:
            test_user = User(
                username='user',
                password='user123',
                email='user@siem.local',
                role='user',
                created_at=datetime.datetime.utcnow(),
                is_active=True
            )
            db.session.add(test_user)
            db.session.commit()
            print("✅ Test user created successfully!")
            print("Username: user")
            print("Password: user123")
        else:
            print("✅ Test user already exists!")

if __name__ == '__main__':
    setup_admin() 
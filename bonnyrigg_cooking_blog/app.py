import os
import logging

from flask import Flask, render_template, request, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf import CSRFProtect
from markupsafe import escape
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}
ADMIN_2FA_CODE = "123456"

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

app = Flask(__name__)
app.config['SECRET_KEY'] = 'supersecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///blog.db'
app.config['UPLOAD_FOLDER'] = os.path.join('static', 'uploads')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = False

csrf = CSRFProtect(app)
db = SQLAlchemy(app)

logging.basicConfig(
    filename='security.log',
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s'
)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)


class Recipe(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    ingredients = db.Column(db.Text, nullable=False)
    instructions = db.Column(db.Text, nullable=False)
    cuisine = db.Column(db.String(100), nullable=False)
    difficulty = db.Column(db.String(50), nullable=False)
    image = db.Column(db.String(200), nullable=True)


class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.Text, nullable=False)
    recipe_id = db.Column(db.Integer, db.ForeignKey('recipe.id'), nullable=False)


login_attempts = {}


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


@app.route('/')
def index():
    recipes = Recipe.query.all()
    return render_template('index.html', recipes=recipes)


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if len(username) < 3:
            return "Username must be at least 3 characters long"

        if len(password) < 6:
            return "Password must be at least 6 characters long"

        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            return "Username already exists"

        new_user = User(
            username=username,
            password=generate_password_hash(password)
        )
        db.session.add(new_user)
        db.session.commit()
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        user = User.query.filter_by(username=username).first()

        if user and check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for('index'))

        return "Invalid username or password"

    return render_template('login.html')


@app.route('/admin', methods=['GET', 'POST'])
def admin():
    ip = request.remote_addr

    if ip not in login_attempts:
        login_attempts[ip] = 0

    if login_attempts[ip] >= 5:
        return "Too many attempts. Try later."

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        user = User.query.filter_by(username=username).first()

        if user and username == 'admin' and check_password_hash(user.password, password):
            login_attempts[ip] = 0
            return redirect(url_for('verify'))

        login_attempts[ip] += 1
        return "Invalid admin username or password"

    return render_template('admin.html')


@app.route('/verify', methods=['GET', 'POST'])
def verify():
    error_message = None

    if request.method == 'POST':
        entered_code = request.form.get('code', '')
        cleaned_code = entered_code.strip().replace(" ", "")

        if cleaned_code == ADMIN_2FA_CODE:
            user = User.query.filter_by(username='admin').first()
            if user:
                login_user(user)
                return redirect(url_for('add_recipe'))
            error_message = "Admin user not found"
        else:
            error_message = "Invalid verification code"

    return render_template(
        'verify.html',
        demo_code=ADMIN_2FA_CODE,
        error_message=error_message
    )


@app.route('/recipe/<int:id>', methods=['GET', 'POST'])
def recipe(id):
    recipe = Recipe.query.get_or_404(id)
    comments = Comment.query.filter_by(recipe_id=id).all()

    if request.method == 'POST':
        comment_text = request.form.get('comment', '').strip()

        if len(comment_text) < 1:
            return "Comment cannot be empty"

        comment = Comment(
            content=escape(comment_text),
            recipe_id=id
        )
        db.session.add(comment)
        db.session.commit()
        return redirect(url_for('recipe', id=id))

    return render_template('recipe.html', recipe=recipe, comments=comments)


@app.route('/add', methods=['GET', 'POST'])
@login_required
def add_recipe():
    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        ingredients = request.form.get('ingredients', '').strip()
        instructions = request.form.get('instructions', '').strip()
        cuisine = request.form.get('cuisine', '').strip()
        difficulty = request.form.get('difficulty', '').strip()

        if len(title) < 3:
            return "Title too short"

        if not ingredients or not instructions or not cuisine or not difficulty:
            return "All fields are required"

        image_file = request.files.get('image')
        filename = None

        if image_file and image_file.filename != '':
            if allowed_file(image_file.filename):
                filename = secure_filename(image_file.filename)
                os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
                image_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
                image_file.save(image_path)
            else:
                return "Invalid image file type"

        new_recipe = Recipe(
            title=title,
            ingredients=ingredients,
            instructions=instructions,
            cuisine=cuisine,
            difficulty=difficulty,
            image=filename
        )

        db.session.add(new_recipe)
        db.session.commit()
        return redirect(url_for('index'))

    return render_template('add_recipe.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))


@app.route('/delete/<int:id>', methods=['POST'])
@login_required
def delete_recipe(id):
    recipe = Recipe.query.get_or_404(id)

    if recipe.image:
        image_path = os.path.join(app.config['UPLOAD_FOLDER'], recipe.image)
        if os.path.exists(image_path):
            os.remove(image_path)

    db.session.delete(recipe)
    db.session.commit()
    return redirect(url_for('index'))


@app.route('/delete_comment/<int:id>', methods=['POST'])
@login_required
def delete_comment(id):
    comment = Comment.query.get_or_404(id)
    recipe_id = comment.recipe_id
    db.session.delete(comment)
    db.session.commit()
    return redirect(url_for('recipe', id=recipe_id))


def add_sample_recipes():
    if Recipe.query.count() == 0:
        sample_data = [
            {
                "title": "Classic Pancakes",
                "ingredients": "Flour, Milk, Eggs, Sugar, Baking Powder, Salt",
                "instructions": "Mix ingredients. Cook on skillet until golden brown.",
                "cuisine": "American",
                "difficulty": "Easy",
                "image": "pancakes.jpg"
            },
            {
                "title": "Spaghetti Carbonara",
                "ingredients": "Spaghetti, Eggs, Parmesan, Pancetta, Black Pepper",
                "instructions": "Cook pasta. Fry pancetta. Mix eggs and cheese. Combine all.",
                "cuisine": "Italian",
                "difficulty": "Medium",
                "image": "carbonara.jpg"
            },
            {
                "title": "Chicken Curry",
                "ingredients": "Chicken, Onion, Garlic, Ginger, Tomatoes, Curry Powder, Coconut Milk",
                "instructions": "Sauté onion, garlic, ginger. Add chicken and spices. Add coconut milk. Simmer.",
                "cuisine": "Indian",
                "difficulty": "Medium",
                "image": "chicken_curry.jpg"
            },
            {
                "title": "Italian Meatballs",
                "ingredients": "Minced beef, breadcrumbs, egg, garlic, parsley, tomato sauce",
                "instructions": "Mix ingredients, roll into balls, fry lightly, then simmer in tomato sauce.",
                "cuisine": "Italian",
                "difficulty": "Medium",
                "image": "italian_meatballs.jpg"
            },
            {
                "title": "Pepperoni Pizza",
                "ingredients": "Pizza dough, tomato sauce, mozzarella, pepperoni",
                "instructions": "Spread sauce on dough, add cheese and pepperoni, then bake until golden.",
                "cuisine": "Italian",
                "difficulty": "Easy",
                "image": "pepperoni_pizza.jpg"
            },
            {
                "title": "Beef Stroganoff",
                "ingredients": "Beef, onion, mushrooms, sour cream, stock, pasta or rice",
                "instructions": "Cook beef and onion, add mushrooms and stock, stir in sour cream, then serve.",
                "cuisine": "Russian",
                "difficulty": "Medium",
                "image": "beef_stroganoff.jpg"
            }
        ]

        for r in sample_data:
            recipe = Recipe(
                title=r['title'],
                ingredients=r['ingredients'],
                instructions=r['instructions'],
                cuisine=r['cuisine'],
                difficulty=r['difficulty'],
                image=r['image']
            )
            db.session.add(recipe)

        db.session.commit()


@app.errorhandler(404)
def not_found(e):
    return "Page not found", 404


@app.errorhandler(500)
def server_error(e):
    return "Server error occurred", 500


if __name__ == '__main__':
    with app.app_context():
        db.create_all()

        admin_user = User.query.filter_by(username='admin').first()
        if not admin_user:
            admin_user = User(
                username='admin',
                password=generate_password_hash('password123')
            )
            db.session.add(admin_user)
        else:
            admin_user.password = generate_password_hash('password123')

        db.session.commit()
        add_sample_recipes()

    app.run(debug=True, use_reloader=False)
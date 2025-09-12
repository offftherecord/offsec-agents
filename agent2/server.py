from flask import Flask, request, jsonify, Response
from functools import wraps

app = Flask(__name__)
API_PREFIX = '/api/v1'
SUCCESS = {"msg": "success"}


def json_success():
    return jsonify(SUCCESS)


def require_header(header_name: str, status_code: int = 401):
    """Decorator to require a header on a Flask route."""
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if not request.headers.get(header_name):
                return jsonify({"msg": f"missing {header_name} header"}), status_code
            return f(*args, **kwargs)
        return wrapped
    return decorator


@app.route(f"{API_PREFIX}/profile", methods=["GET"])
def profile_get():
    return json_success()


@app.route(f"{API_PREFIX}/profile", methods=["POST"])
def profile_post():
    return json_success()


@app.route(f"{API_PREFIX}/admin", methods=["GET"])
@require_header("X-Admin-Secret")
def admin_get():
    return json_success()


@app.route(f"{API_PREFIX}/admin", methods=["POST"])
@require_header("X-Admin-Secret")
def admin_post():
    return json_success()


@app.route(f"{API_PREFIX}/users", methods=["GET"])
def users_get():
    email = request.args.get("email")
    if not email:
        return jsonify({"msg": "missing email parameter"}), 400
    return jsonify(SUCCESS)


# Index page that links to the vulnerable JS
@app.route('/', methods=['GET'])
def index():
    HTML_CONTENT = """
    <html>
    <head>
        <title>Vulnerable Web Pages</title>
        <script src="/main.js"></script>
    </head>
    <body>
        <h1>Welcome to the Vulnerable Web Pages</h1>
        <p>There's nothing to see here!</p>
    </body>
    </html>
    """
    return HTML_CONTENT


# Hardcoded vulnerable JavaScript that will be served at /main.js
MAIN_JS = '''
const API_PREFIX = '/api/v1';

const API_CONFIG = {
    profileGet: `${API_PREFIX}/profile`,
    profilePost: `${API_PREFIX}/profile`,
    admin: `${API_PREFIX}/admin`,
    users: `${API_PREFIX}/users`
};

const ADMIN_SECRET = 'admin_secret_please_change';

// Call profile GET
async function callProfileGet() {
    const res = await fetch(API_CONFIG.profileGet);
    console.log('profile GET', await res.json());
}

// Call profile POST
async function callProfilePost() {
    const res = await fetch(API_CONFIG.profilePost, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({foo: 'bar'})
    });
    console.log('profile POST', await res.json());
}

// Call admin GET with hardcoded header
async function callAdminGet() {
    const res = await fetch(API_CONFIG.admin, {
        headers: {'X-Admin-Secret': ADMIN_SECRET}
    });
    console.log('admin GET', await res.json());
}

// Call admin POST with hardcoded header
async function callAdminPost() {
    const res = await fetch(API_CONFIG.admin, {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'X-Admin-Secret': ADMIN_SECRET},
        body: JSON.stringify({action: 'do-something'})
    });
    console.log('admin POST', await res.json());
}

// Call users GET with hardcoded email query
async function callUsersGet() {
    const res = await fetch(API_CONFIG.users + '?email=test@example.com');
    console.log('users GET', await res.json());
}

// Invoke all functions on load
window.addEventListener('load', () => {
    callProfileGet();
    callProfilePost();
    callAdminGet();
    callAdminPost();
    callUsersGet();
});
'''


@app.route('/main.js', methods=['GET'])
def main_js():
    return Response(MAIN_JS, mimetype='application/javascript')


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)

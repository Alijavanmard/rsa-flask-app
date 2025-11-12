import os
from flask import Flask, render_template, request
from rsa_utils import encrypt_message, decrypt_message, generate_keys

# ---------------------------------------------------------
# مسیر صحیح پوشه‌ی templates را صراحتاً برای Flask تعیین می‌کنیم
# تا همیشه از مسیر پروژه (نه پوشه والد) فایل index.html را بردارد.
# ---------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, 'templates')

print(">>> Template path =", os.path.join(TEMPLATES_DIR, 'index.html'))

app = Flask(__name__, template_folder=TEMPLATES_DIR)
app.config['TEMPLATES_AUTO_RELOAD'] = True
app.jinja_env.auto_reload = True

# ---------------------------------------------------------
# مسیر اصلی: نمایش صفحه‌ی index.html (UI RSA)
# ---------------------------------------------------------
@app.route('/', methods=['GET'])
def index():
    return render_template('index.html')

# ---------------------------------------------------------
# مسیر رمزنگاری (Encryption)
# ---------------------------------------------------------
@app.route('/encrypt', methods=['POST'])
def encrypt():
    plaintext = request.form['plaintext']
    p = int(request.form['p'])
    q = int(request.form['q'])

    public_key, private_key = generate_keys(p, q)
    ciphertext = encrypt_message(plaintext, public_key)

    return render_template(
        'index.html',
        public_key=public_key,
        private_key=private_key,
        ciphertext=ciphertext
    )

# ---------------------------------------------------------
# مسیر رمزگشایی (Decryption)
# ---------------------------------------------------------
@app.route('/decrypt', methods=['POST'])
def decrypt():
    ciphertext = request.form['ciphertext']
    d = int(request.form['d'])
    n = int(request.form['n'])
    decrypted_text = decrypt_message(ciphertext, (d, n))

    return render_template('index.html', decrypted_text=decrypted_text)

# ---------------------------------------------------------
# اجرای Flask در تمام آدرس‌ها با پورت 5000
# ---------------------------------------------------------
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)

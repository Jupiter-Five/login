from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from passlib.hash import pbkdf2_sha256
import re
import random
import smtplib
from email.mime.text import MIMEText
from email.header import Header
import sys
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

app = Flask(__name__)
# 数据库配置
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# 临时存储验证码（生产环境建议用Redis）
verify_code_cache = {}

# 邮箱配置（需替换为自己的邮箱信息）
EMAIL_HOST = 'smtp.qq.com'  # QQ邮箱SMTP服务器
EMAIL_PORT = 465
EMAIL_USER = '3201089783@qq.com'  # 发送验证码的邮箱
EMAIL_PASS = 'olwoajtsbvbqdffb'  # 邮箱SMTP授权码（不是登录密码）

# 用户模型（新增手机号字段）
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    phone = db.Column(db.String(20), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    # 密码加密
    def set_password(self, password):
        self.password_hash = pbkdf2_sha256.hash(password)

    # 密码验证
    def check_password(self, password):
        return pbkdf2_sha256.verify(password, self.password_hash)

# 初始化数据库
with app.app_context():
    db.create_all()

# 工具函数：验证格式
def is_valid_email(email):
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def is_valid_phone(phone):
    pattern = r'^1[3-9]\d{9}$'  # 国内手机号规则
    return re.match(pattern, phone) is not None

# 发送验证码邮件
def send_verify_email(to_email, code):
    try:
        # 邮件内容（纯文本，避免编码问题）
        msg_content = f'你的验证码是：{code}，有效期5分钟'
        msg = MIMEText(msg_content, 'plain', 'utf-8')
        
        # 修复From头信息（必须是真实的发送邮箱地址，不能是中文）
        msg['From'] = EMAIL_USER  # 替换为发送邮箱，如'123456@qq.com'
        msg['To'] = to_email
        msg['Subject'] = Header("验证码通知", 'utf-8')  # 标题仍可保留中文

        # 发送邮件
        server = smtplib.SMTP_SSL(EMAIL_HOST, EMAIL_PORT)
        server.login(EMAIL_USER, EMAIL_PASS)
        server.sendmail(EMAIL_USER, [to_email], msg.as_string())
        server.quit()
        return True
    except Exception as e:
        print(f"发送邮件失败：{e}")
        return False

# 生成6位数字验证码
def generate_verify_code():
    return ''.join([str(random.randint(0, 9)) for _ in range(6)])

# 1. 获取注册验证码接口
@app.route('/api/send_register_code', methods=['POST'])
def send_register_code():
    try:
        data = request.get_json()
        email = data.get('email')

        if not email or not is_valid_email(email):
            return jsonify({'code': 400, 'msg': '请输入正确的邮箱地址'}), 400

        # 检查邮箱是否已注册
        if User.query.filter_by(email=email).first():
            return jsonify({'code': 409, 'msg': '该邮箱已被注册'}), 409

        # 生成并存储验证码（有效期5分钟）
        code = generate_verify_code()
        verify_code_cache[email] = {
            'code': code,
            'expire': 300  # 5分钟=300秒
        }

        # 发送验证码
        if send_verify_email(email, code):
            return jsonify({'code': 200, 'msg': '验证码已发送至你的邮箱，请查收'}), 200
        else:
            return jsonify({'code': 500, 'msg': '验证码发送失败，请稍后重试'}), 500
    except Exception as e:
        return jsonify({'code': 500, 'msg': f'发送失败：{str(e)}'}), 500

# 2. 注册接口（需验证邮箱验证码）
@app.route('/api/register', methods=['POST'])
def register():
    try:
        data = request.get_json()
        username = data.get('username')
        email = data.get('email')
        phone = data.get('phone')
        password = data.get('password')
        verify_code = data.get('verify_code')

        # 参数校验
        if not all([username, email, phone, password, verify_code]):
            return jsonify({'code': 400, 'msg': '所有字段不能为空'}), 400
        
        if len(username) < 3 or len(username) > 50:
            return jsonify({'code': 400, 'msg': '用户名长度需在3-50位之间'}), 400
        
        if not is_valid_email(email):
            return jsonify({'code': 400, 'msg': '邮箱格式不正确'}), 400
        
        if not is_valid_phone(phone):
            return jsonify({'code': 400, 'msg': '手机号格式不正确'}), 400
        
        if len(password) < 6:
            return jsonify({'code': 400, 'msg': '密码长度不能少于6位'}), 400

        # 校验验证码
        if email not in verify_code_cache or verify_code_cache[email]['code'] != verify_code:
            return jsonify({'code': 400, 'msg': '验证码错误'}), 400

        # 检查唯一性
        if User.query.filter_by(username=username).first():
            return jsonify({'code': 409, 'msg': '用户名已存在'}), 409
        if User.query.filter_by(email=email).first():
            return jsonify({'code': 409, 'msg': '邮箱已被注册'}), 409
        if User.query.filter_by(phone=phone).first():
            return jsonify({'code': 409, 'msg': '手机号已被注册'}), 409

        # 创建用户
        new_user = User(username=username, email=email, phone=phone)
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()

        # 清除验证码
        del verify_code_cache[email]

        return jsonify({'code': 200, 'msg': '注册成功！'}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'code': 500, 'msg': f'注册失败：{str(e)}'}), 500

# 3. 登录接口（支持用户名/邮箱/手机号）
@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        account = data.get('account')  # 用户名/邮箱/手机号
        password = data.get('password')

        if not account or not password:
            return jsonify({'code': 400, 'msg': '账号和密码不能为空'}), 400

        # 多方式查询用户
        user = None
        if is_valid_phone(account):
            user = User.query.filter_by(phone=account).first()
        elif is_valid_email(account):
            user = User.query.filter_by(email=account).first()
        else:
            user = User.query.filter_by(username=account).first()

        # 验证密码
        if not user or not user.check_password(password):
            return jsonify({'code': 401, 'msg': '登录失败：账号或密码错误'}), 401

        return jsonify({'code': 200, 'msg': '登录成功！'}), 200
    except Exception as e:
        return jsonify({'code': 500, 'msg': f'登录失败：{str(e)}'}), 500

# 4. 忘记密码-获取重置验证码
@app.route('/api/send_reset_code', methods=['POST'])
def send_reset_code():
    try:
        data = request.get_json()
        email = data.get('email')

        if not email or not is_valid_email(email):
            return jsonify({'code': 400, 'msg': '请输入正确的邮箱地址'}), 400

        # 检查邮箱是否已注册
        if not User.query.filter_by(email=email).first():
            return jsonify({'code': 404, 'msg': '该邮箱未注册'}), 404

        # 生成并存储验证码
        code = generate_verify_code()
        verify_code_cache[f'reset_{email}'] = {
            'code': code,
            'expire': 300
        }

        # 发送验证码
        if send_verify_email(email, code):
            return jsonify({'code': 200, 'msg': '重置验证码已发送至你的邮箱'}), 200
        else:
            return jsonify({'code': 500, 'msg': '验证码发送失败'}), 500
    except Exception as e:
        return jsonify({'code': 500, 'msg': f'发送失败：{str(e)}'}), 500

# 5. 重置密码接口
@app.route('/api/reset_password', methods=['POST'])
def reset_password():
    try:
        data = request.get_json()
        email = data.get('email')
        verify_code = data.get('verify_code')
        new_password = data.get('new_password')

        # 参数校验
        if not all([email, verify_code, new_password]):
            return jsonify({'code': 400, 'msg': '所有字段不能为空'}), 400
        
        if not is_valid_email(email):
            return jsonify({'code': 400, 'msg': '邮箱格式不正确'}), 400
        
        if len(new_password) < 6:
            return jsonify({'code': 400, 'msg': '新密码长度不能少于6位'}), 400

        # 校验验证码
        cache_key = f'reset_{email}'
        if cache_key not in verify_code_cache or verify_code_cache[cache_key]['code'] != verify_code:
            return jsonify({'code': 400, 'msg': '验证码错误'}), 400

        # 修改密码
        user = User.query.filter_by(email=email).first()
        user.set_password(new_password)
        db.session.commit()

        # 清除验证码
        del verify_code_cache[cache_key]

        return jsonify({'code': 200, 'msg': '密码重置成功！'}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'code': 500, 'msg': f'重置失败：{str(e)}'}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
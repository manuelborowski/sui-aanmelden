# -*- coding: utf-8 -*-

from flask import redirect, render_template, url_for, request
from flask_login import login_required, login_user, logout_user
from sqlalchemy import func

from app import log, db, flask_app
from . import auth
from .forms import LoginForm
from app.data.models import User
from app.presentation.layout import utils
from app.private_access import get_client_ip, is_local_request
import datetime, hashlib, hmac, json, time

@auth.route('/', methods=['POST', 'GET'])
def login():
    form = LoginForm(request.form)
    if form.validate() and request.method == 'POST':
        user = User.query.filter_by(username=func.binary(form.username.data)).first()
        if user is not None and user.verify_password(form.password.data):
            login_user(user)
            log.info(u'user {} logged in'.format(user.username))
            user.last_login = datetime.datetime.now()
            try:
                db.session.commit()
            except Exception as e:
                log.error(u'Could not save timestamp: {}'.format(e))
                utils.flash_plus(u'Fout in database', e)
                return redirect(url_for('auth.login'))
            # Ok, continue
            return redirect(url_for('registration.show'))
        else:
            utils.flash_plus(u'Ongeldige gebruikersnaam of paswoord')
            log.error(u'Invalid username/password')
    return render_template('auth/login.html', form=form, title='Login')


@auth.route('/logout')
@login_required
def logout():
    log.info(u'User logged out')
    logout_user()
    return redirect(url_for('auth.login'))


SMARTSCHOOL_ALLOWED_BASE_ROLES = [
    'Andere',
    'Leerkracht',
    'Directie'
]


SMARTSCHOOL_PROFILE_MAX_AGE = 120  # seconds


def smartschool_app_uri():
    return f'{flask_app.config["SMARTSCHOOL_OUATH_REDIRECT_URI"]}/ss'


# The profile is passed via the browser of the user, so check that it is signed by the smartschool login server.
# If no key is configured, the profile cannot be checked and is accepted from local ip addresses only
def is_smartschool_profile_valid():
    key = flask_app.config.get('SMARTSCHOOL_PROFILE_KEY')
    if not key:
        return is_local_request()
    timestamp = request.args.get('timestamp', '')
    message = f'{timestamp}\n{smartschool_app_uri()}\n{request.args.get("profile", "")}'
    signature = hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature.encode(), request.args.get('signature', '').encode()):
        return False
    return abs(time.time() - int(timestamp)) <= SMARTSCHOOL_PROFILE_MAX_AGE


@auth.route('/ss', methods=['POST', 'GET'])
def login_ss():
    if 'version' in request.args:
        if not is_smartschool_profile_valid():
            log.error(f'Smartschool profile not signed, not valid or too old, from {get_client_ip()}')
            utils.flash_plus('Aanmelden via Smartschool is niet gelukt, probeer opnieuw')
            return redirect(url_for('auth.login'))
        profile = json.loads(request.args['profile'])

        if not 'username' in profile:  # not good
            log.error(f'Smartschool geeft een foutcode terug: {profile["error"]}')
            return redirect(url_for('auth.login'))

        if profile['basisrol'] in SMARTSCHOOL_ALLOWED_BASE_ROLES:
            # Students are NOT allowed to log in
            user = User.query.filter_by(username=func.binary(profile['username']), user_type=User.USER_TYPE.OAUTH).first()
            # From a public ip address, only users with the remote-flag set are allowed
            if not is_local_request() and not (user and user.remote):
                log.error(f'Remote access not allowed for smartschool user {profile["username"]}, from {get_client_ip()}')
                utils.flash_plus('Je hebt geen toegang van buiten het lokale netwerk')
                return redirect(url_for('auth.login'))
            profile['last_login'] = datetime.datetime.now()
            if user:
                profile['first_name'] = profile['name']
                profile['last_name'] = profile['surname']
                user.email = profile['email']
            else:
                user = User()
                user.first_name = profile['name']
                user.last_name = profile['surname']
                user.username = profile['username']
                user.user_type = User.USER_TYPE.OAUTH
                user.level = 3
                db.session.add(user)
            user.last_login = datetime.datetime.now()
            db.session.commit()
            login_user(user)
            log.info(u'OAUTH user {} logged in'.format(user.username))
            if not user:
                log.error('Could not save user')
                return redirect(url_for('auth.login'))
            # Ok, continue
            return redirect(url_for('registration.show'))
    else:
        return redirect(f'{flask_app.config["SMARTSCHOOL_OAUTH_SERVER"]}?app_uri={smartschool_app_uri()}')

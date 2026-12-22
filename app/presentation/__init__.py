from app import flask_app, log, login_manager
from app.presentation.layout.utils import flash_plus
from app.private_access import get_client_ip, is_access_allowed
from flask import redirect, request, url_for
from flask_login import current_user, logout_user
import json

# Always accessible, also from a public ip address: the parents register and pick a timeslot without logging in.
# The guest pages (blueprint guest) post their data to api.register_add and api.register_update.
PUBLIC_BLUEPRINTS = ['guest']
PUBLIC_ENDPOINTS = ['static', 'serve_js', 'auth.login', 'auth.login_ss', 'api.register_add', 'api.register_update']


# All the rest is, from a public ip address, accessible for users with the remote-flag set only.
@flask_app.before_request
def check_remote_access():
    if request.endpoint is None or request.endpoint in PUBLIC_ENDPOINTS or request.blueprint in PUBLIC_BLUEPRINTS:
        return
    if is_access_allowed():
        return
    if request.blueprint == 'api':
        log.error(f'API, access from public ip address not allowed, from {get_client_ip()}, URI {request.url[:150]}')
        return json.dumps({'status': False, 'data': 'No access to the API from a public ip address'})
    if current_user.is_authenticated:
        log.error(f'Remote access not allowed for user {current_user.username}, from {get_client_ip()}')
        logout_user()
        flash_plus('Je hebt geen toegang van buiten het lokale netwerk')
        return redirect(url_for('auth.login'))
    return login_manager.unauthorized()


#called each time a request is received from the client.
# @flask_app.context_processor
# def inject_academic_year():
#     test_server = mutils.return_common_info()
#     return dict(test_server=test_server)
#

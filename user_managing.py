import datetime

import requests
import zenora
from flask import current_app, request, redirect, url_for
from flask_login import current_user, logout_user
from flask_principal import Permission, RoleNeed, identity_loaded, UserNeed, identity_changed, Identity
from requests import HTTPError
from zenora import BadTokenError

import objects
from blueprints.index.api.wsapi import wsapi
from models import User, DiscordOAuth, Position
from objects import login_manager, app

super_admin_permission = Permission(RoleNeed("super_admin"))
admin_permission = Permission(RoleNeed("admin"), RoleNeed("super_admin"))
manage_news_permission = Permission(RoleNeed("manage_news"), RoleNeed("admin"), RoleNeed("super_admin"))
manage_mps_permission = Permission(RoleNeed("manage_mps"), RoleNeed("admin"), RoleNeed("super_admin"))
manage_positions_permission = Permission(RoleNeed("manage_positions"), RoleNeed("admin"), RoleNeed("super_admin"))
ban_users_permission = Permission(RoleNeed("ban_users"), RoleNeed("admin"), RoleNeed("super_admin"))
cbt_permission = Permission(RoleNeed("cbt"), RoleNeed("admin"), RoleNeed("super_admin"))

user_list_permission = Permission(RoleNeed("admin"), RoleNeed("manage_positions"), RoleNeed("ban_users"),
                                  RoleNeed("super_admin"))
admin_section_permission = Permission(RoleNeed("admin"), RoleNeed("manage_positions"), RoleNeed("ban_users"),
                                      RoleNeed("manage_news"), RoleNeed("manage_mps"), RoleNeed("super_admin"))

all_roles = {
    "super_admin": "Главный админ",
    "admin": "Админ",
    "manage_positions": "Управление должностями",
    "ban_users": "Бан пользователей",
    "manage_news": "Управление новостями",
    "manage_mps": "Управление МП",
    "cbt": "ОБТ"
}


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


@identity_loaded.connect_via(app)
def on_identity_loaded(sender, identity):
    identity.user = current_user

    if hasattr(current_user, "id"):
        identity.provides.add(UserNeed(current_user.id))

    if hasattr(current_user, "role_list"):
        for role in current_user.role_list:
            identity.provides.add(RoleNeed(role))


@objects.principals.identity_loader
def load_identity_when_session_expires():
    if hasattr(current_user, 'id'):
        return Identity(current_user.id)


@app.before_request
def ban_checker():
    if not request.endpoint or request.endpoint.endswith(
            "static") or current_user.is_anonymous or not current_user.is_banned:
        return

    logout_user()

    redirect(url_for("index.account.login", message_text="Вы забанены.", error_message="true"))


def get_all_positions():
    return {x.id: x.name for x in Position.query.all()}


def update_user_roles(user_id: int, roles: list[str]):
    user = User.query.filter_by(id=user_id).first()
    user.role_list = roles
    objects.db.session.commit()

    identity_changed.send(current_app._get_current_object(), identity=Identity(user_id))


def can_edit_user(user: User):
    return ("super_admin" in current_user.role_list) or (
            "admin" in current_user.role_list and "super_admin" not in user.role_list)


def remove_user_discord_profile(user: User):
    DiscordOAuth.query.filter_by(user_id=user.id).delete()
    user.subscribed_mps = []
    objects.db.session.commit()

    objects.cache.delete_memoized(get_user_discord_profile, user)


def refresh_token(oauth_entry: DiscordOAuth):
    data = {
        'grant_type': 'refresh_token',
        'refresh_token': oauth_entry.token["refresh_token"],
    }

    headers = {
        'Content-Type': 'application/x-www-form-urlencoded'
    }

    r = requests.post("https://discord.com/api/v10/oauth2/token", data=data, headers=headers, auth=(
        objects.site_config["DISCORD_CLIENT_ID"], objects.site_config["DISCORD_CLIENT_SECRET"]))
    r.raise_for_status()

    oauth_entry.token = r.json()
    objects.db.session.commit()


@objects.cache.memoize(timeout=3600)
def get_user_discord_profile(user: User) -> zenora.User | None:
    oauth_entry = DiscordOAuth.query.filter_by(user_id=user.id).first()

    if not oauth_entry:
        return None

    try:
        client = zenora.APIClient(oauth_entry.token["access_token"], bearer=True)
    except BadTokenError:
        if oauth_entry.expiry_date is None or oauth_entry.expiry_date <= datetime.datetime.now():
            try:
                refresh_token(oauth_entry)
                return get_user_discord_profile(user)
            except HTTPError:
                pass

        remove_user_discord_profile(user)
        return None

    discord_user = client.users.get_current_user()

    if not oauth_entry.discord_user_id:
        oauth_entry.discord_user_id = discord_user.id
        objects.db.session.commit()

        wsapi.emit_user_discord_account_linked(current_user)

    return discord_user

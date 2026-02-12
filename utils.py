import re

import flask
from markupsafe import escape

urls_pattern = re.compile(r"((https?):((//)|(\\\\))+[\w\d:#@%/;$()~_?\+-=\\\.&]*)", re.MULTILINE | re.UNICODE)


def urls_to_hrefs(text: str):
    value = urls_pattern.sub(r'<a href="\1" target="_blank">\1</a>', escape(text))

    return value


def flash(message: str, category: str = "success"):
    flask.flash({"title": "", "message": message}, category)

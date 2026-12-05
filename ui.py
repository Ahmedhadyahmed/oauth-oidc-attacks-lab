"""Tiny shared HTML helper so both Flask apps look consistent."""
from flask import render_template_string
from markupsafe import Markup
import config

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>{{ title }}</title>
<style>
 body{font-family:system-ui,Arial,sans-serif;max-width:640px;margin:40px auto;padding:0 16px;color:#222}
 .bar{padding:8px 12px;border-radius:6px;font-size:13px;margin-bottom:20px;
      background:{{ '#fde8e8' if mode=='vulnerable' else '#e6f4ea' }};
      border:1px solid {{ '#e0a0a0' if mode=='vulnerable' else '#9bcfa8' }}}
 button,.btn{background:#2b5fd9;color:#fff;border:0;padding:9px 16px;border-radius:6px;
      font-size:15px;cursor:pointer;text-decoration:none;display:inline-block}
 .deny{background:#777} input{padding:8px;margin:4px 0;width:100%;box-sizing:border-box}
 code,pre{background:#f3f3f3;padding:2px 5px;border-radius:4px;word-break:break-all}
 pre{white-space:pre-wrap;overflow-wrap:anywhere}
 table{border-collapse:collapse} td{padding:4px 12px 4px 0;vertical-align:top}
</style></head><body>
<div class="bar"><b>{{ role }}</b> &middot; mode: <b>{{ mode }}</b></div>
{{ body }}
</body></html>"""


def render_page(role, title, body_template, **ctx):
    """Render body_template (autoescaped) inside the common page frame."""
    body = Markup(render_template_string(body_template, **ctx))
    return render_template_string(PAGE, title=title, body=body, role=role, mode=config.MODE)

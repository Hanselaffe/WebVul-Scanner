from __future__ import annotations

import requests
from flask import Blueprint, render_template, request

from scanner import baseline

main = Blueprint("main", __name__)


@main.route("/")
def index():
    return render_template("index.html")


@main.route("/scan", methods=["POST"])
def scan():
    url = request.form.get("url", "").strip()
    authorized = request.form.get("authorized") == "yes"

    if not authorized:
        return render_template(
            "index.html",
            error="Confirm that you are authorized to assess this URL.",
            url=url,
        ), 400

    try:
        result = baseline.scan(url).as_dict()
    except (requests.RequestException, ValueError) as exc:
        return render_template("index.html", error=f"Scan failed: {exc}", url=url), 400

    return render_template("index.html", results=result, url=url)

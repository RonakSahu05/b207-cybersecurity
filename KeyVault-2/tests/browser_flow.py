"""Run from the repository root with python -m tests.browser_flow chromium."""

import argparse
import socket
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from vault.__main__ import HOST, build_server

MASTER = "this is a disposable passphrase"


def available_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def credentials(page, name, password=MASTER):
    page.fill("#name", name)
    page.fill("#master", password)


def sign_in(page, url, name):
    page.goto(url)
    credentials(page, name)
    page.click("#submitAuth")
    expect(page.locator("#vault")).to_be_visible()


def exercise(browser, url, width, screenshots=None):
    errors = []
    desktop = width > 740
    chromium = browser.browser_type.name == "chromium"
    context = browser.new_context(viewport={"width": width, "height": 940 if desktop else 844})
    if chromium:
        context.grant_permissions(["clipboard-write", "clipboard-read"])
    context.set_default_timeout(10000)
    context.on("weberror", lambda error: errors.append(str(error.error)))
    page = context.new_page()
    name = "personal" if desktop else "weekend"
    page.goto(url)
    if screenshots:
        page.screenshot(path=screenshots / f"start-{width}.png", full_page=True)
    page.click("#switch")
    credentials(page, name, "x" * 257)
    page.fill("#again", "x" * 257)
    assert len(page.input_value("#master")) == 257
    assert not page.locator("#master").evaluate("field => field.validity.valid")
    credentials(page, name)
    page.fill("#again", MASTER + "x")
    page.click("#submitAuth")
    expect(page.locator("#authError")).to_contain_text("match")
    page.fill("#again", MASTER)
    page.click("#submitAuth")
    expect(page.locator(".empty")).to_be_visible()

    # Closing a draft should clear it, including any custom validation errors.
    page.click("#add")
    page.fill("#service", "Discard me")
    page.fill("#password", "x" * 513)
    page.click("#save")
    expect(page.locator("#password")).to_have_value("x" * 513)
    assert not page.locator("#password").evaluate("field => field.validity.valid")
    page.click("#editor .dismiss")
    expect(page.locator("#password")).to_have_value("")

    def lose_reply(route):
        # Let the database write finish, then drop the response on its way back.
        assert route.request.method == "POST"
        assert route.fetch().status == 201
        route.abort()

    for service, user in [
        ("Calendar", "desk@example.org"),
        ("Mail", "alex@example.org"),
        ("GitHub", "alex-dev"),
        ("Figma", "design@example.org"),
    ]:
        page.click("#add")
        expect(page.locator("#service")).to_have_value("")
        page.fill("#service", service)
        page.fill("#username", user)
        page.click("#suggest")
        page.click("#use")
        secret = page.input_value("#password")
        assert len(secret) == 24
        if service == "Calendar":
            page.route("**/api/logins", lose_reply, times=1)
            page.click("#save")
            expect(page.locator("#editError")).to_contain_text("reach KeyVault")
            expect(page.locator("#password")).to_have_value(secret)
        page.click("#save")
        page.get_by_text(service, exact=True).wait_for()
    expect(page.locator(".row")).to_have_count(4)
    if screenshots:
        page.mouse.move(1, 1)
        expect(page.locator("#toast")).to_be_hidden()
        page.screenshot(path=screenshots / f"vault-{width}.png", full_page=True)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.fill("#query", "absent")
    expect(page.locator(".empty")).to_contain_text("No matches")
    page.fill("#query", "DESIGN@")
    expect(page.locator(".row")).to_have_count(1)
    if chromium:
        page.click(".copy")
        expect(page.locator("#toast")).to_contain_text("copied")
        assert page.evaluate("navigator.clipboard.readText()") == secret
    page.click(".open")
    page.click("#editor .reveal")
    expect(page.locator("#password")).to_have_attribute("type", "text")
    assert page.input_value("#password") == secret
    page.fill("#notes", "  line one\nline two  ")
    label = "Sam’s <calendar>"
    page.fill("#service", label)
    page.click("#save")
    page.get_by_text(label, exact=True).wait_for()
    assert page.locator("calendar").count() == 0
    assert page.evaluate("!localStorage.length && !sessionStorage.length && !document.cookie")

    # Two editors open the same record. Only the first change should stick.
    other = context.new_page()
    sign_in(other, url, name)
    other.get_by_text(label, exact=True).click()
    expect(other.locator("#notes")).to_have_value("  line one\nline two  ")
    page.get_by_text(label, exact=True).click()
    expect(page.locator("#password")).to_have_attribute("type", "password")
    page.fill("#notes", "first edit")
    page.click("#save")
    expect(page.locator("#editor")).to_be_hidden()
    other.fill("#notes", "older copy")
    other.click("#save")
    expect(other.locator("#editError")).to_contain_text("another tab")
    other.click("#editor .dismiss")
    page.click("#signout")
    assert not page.input_value("#password")
    assert not page.input_value("#master")
    assert not page.locator("#rows").inner_text()
    credentials(page, name, "a wrong password")
    page.click("#auth .reveal")
    page.click("#submitAuth")
    expect(page.locator("#authError")).to_contain_text("Check")
    expect(page.locator("#master")).to_have_attribute("type", "password")
    expect(page.locator("#master")).to_have_value("")
    sign_in(page, url, name)
    page.get_by_text(label, exact=True).click()
    expect(page.locator("#notes")).to_have_value("first edit")
    page.once("dialog", lambda d: d.dismiss())
    page.click("#remove")
    expect(page.locator("#editor")).to_be_visible()
    page.once("dialog", lambda d: d.accept())
    page.click("#remove")
    expect(page.locator("#count")).to_have_text("Logins (3)")
    other.get_by_role("button", name="Copy password for " + label).click()
    expect(other.locator("#toast")).to_contain_text("no longer exists")
    expect(other.locator(".row")).to_have_count(3)
    other.click("#signout")
    other.close()

    page.click("#generate")
    page.uncheck("#symbols")
    page.locator("#length").press("End")
    expect(page.locator("#size")).to_have_text("64")
    expect(page.locator("#use")).to_be_enabled()
    generated = page.locator("#result").inner_text()
    assert len(generated) == 64 and generated.isalnum()
    if chromium:
        page.click("#use")
        expect(page.locator("#generator")).to_be_hidden()
        assert page.evaluate("navigator.clipboard.readText()") == generated
    else:
        page.click("#generator .dismiss")
    page.reload()
    expect(page.locator("#auth")).to_be_visible()
    expect(page.locator("#vault")).to_be_hidden()

    # A failed list request must not present the vault as empty.
    page.route("**/api/logins", lambda route: route.abort())
    sign_in(page, url, name)
    expect(page.locator("#retry")).to_be_visible()
    page.unroute("**/api/logins")
    page.click("#retry")
    expect(page.locator("#count")).to_have_text("Logins (3)")
    if chromium:
        # Simulate the browser denying clipboard permission.
        page.evaluate("Object.defineProperty(navigator, 'clipboard', {value: undefined})")
        page.locator(".copy").first.click()
        expect(page.locator("#toast")).to_contain_text("by hand")
        page.click("#generate")
        page.click("#use")
        expect(page.locator("#genError")).to_contain_text("by hand")
        page.click("#generator .dismiss")
    page.click("#signout")
    page.clock.install()
    credentials(page, name)
    page.click("#submitAuth")
    page.locator(".open").first.click()
    expect(page.locator("#editor")).to_be_visible()
    page.clock.fast_forward(545000)
    expect(page.locator(".expiry")).to_be_visible()
    page.clock.fast_forward(60000)
    expect(page.locator("#vault")).to_be_hidden()
    expect(page.locator("#editor")).to_be_hidden()
    assert not page.input_value("#password")
    assert not page.locator("#rows").inner_text()
    assert not errors, errors
    context.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", choices=["chromium", "firefox", "webkit"])
    parser.add_argument("--executable")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp, sync_playwright() as playwright:
        server, url = build_server(Path(temp), available_port())
        server.prepare()
        thread = threading.Thread(target=server.serve, daemon=True)
        thread.start()
        try:
            engine = getattr(playwright, args.engine)
            browser = engine.launch(executable_path=args.executable)
            for width in [1350, 390]:
                exercise(browser, url, width, args.screenshots)
                print(f"Passed on {engine.name} {browser.version} at {width}px", flush=True)
            browser.close()
        finally:
            server.stop()
            thread.join(5)


if __name__ == "__main__":
    main()

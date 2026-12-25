# Arithmetic Captcha Automation Guide

> Companion to `browser-qa/SKILL.md`. How to automate login when the target uses a simple arithmetic captcha.
> Grounded in the 2026-12-20 engagement: the arithmetic captcha was solvable by automation, removing the manual OCR bottleneck.

## 1. The Problem

Arithmetic captchas ("3 + 5 = ?") are common in enterprise applications. They block automated login, which blocks every downstream test that requires a session. Manual solving does not scale to 957 endpoints.

## 2. Detection

Inspect the login page:

```python
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    page = browser.new_page()
    page.goto("https://target/login")
    # Common captcha element patterns
    for sel in ["[class*=captcha]", "[id*=captcha]", "img[src*=captcha]", "[class*=verify]"]:
        print(sel, page.locator(sel).count())
```

## 3. Solving Strategies

### 3.1 DOM Text (Easiest)

Some applications render the expression as text:

```python
import re

def solve_arithmetic(text: str) -> str:
    """Evaluate a simple arithmetic captcha safely."""
    expr = re.sub(r"[=?]", "", text).strip()
    # Allow only digits, operators, parentheses, and whitespace
    if not re.fullmatch(r"[0-9+\-*/() ]+", expr):
        raise ValueError(f"unexpected captcha expression: {expr!r}")
    return str(eval(expr, {"__builtins__": {}}, {}))

expr = page.locator("#captchaText").inner_text()  # "3 + 5 = ?"
page.fill("#captchaInput", solve_arithmetic(expr))
```

### 3.2 Image + OCR

```python
page.locator("#captchaImg").screenshot(path="captcha.png")

import pytesseract
from PIL import Image
text = pytesseract.image_to_string(Image.open("captcha.png"))
# Normalize: remove '=' and '?', keep digits and operators
answer = solve_arithmetic(text)
```

### 3.3 Template Matching

For image captchas with a fixed font:

```python
import cv2
img = cv2.imread("captcha.png", 0)
for digit, template in templates.items():
    res = cv2.matchTemplate(img, template, cv2.TM_CCOEFF_NORMED)
    # Threshold and reconstruct the expression
```

### 3.4 Bypass Attempts (Test First)

Before solving, test whether the captcha can be bypassed:

```bash
# Empty captcha
curl -s -X POST -d 'username=test&password=test&validCode=' https://target/login

# Missing captcha
curl -s -X POST -d 'username=test&password=test' https://target/login

# Reuse a solved captcha
curl -s -X POST -d 'username=test&password=test&validCode=<old>' https://target/login

# Type confusion
curl -s -X POST -d 'username=test&password=test&validCode[]=1' https://target/login
```

If the server accepts an empty captcha, it is a **HIGH** finding (authentication control failure) — document it and skip automation.

## 4. Full Login Flow

```python
#!/usr/bin/env python3
"""Playwright login with arithmetic captcha."""
import re, pytesseract
from PIL import Image
from playwright.sync_api import sync_playwright

def solve_arithmetic(text: str) -> str:
    expr = re.sub(r"[=?]", "", text).strip()
    if not re.fullmatch(r"[0-9+\-*/() ]+", expr):
        raise ValueError(f"unexpected captcha expression: {expr!r}")
    return str(eval(expr, {"__builtins__": {}}, {}))

def solve_captcha(page) -> str:
    text = page.locator("#captchaText").inner_text()
    return solve_arithmetic(text)

def login(url, user, pwd):
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page()
        page.goto(url)
        page.fill("#username", user)
        page.fill("#password", pwd)
        page.fill("#captchaInput", solve_captcha(page))
        page.click("#loginBtn")
        page.wait_for_load_state("networkidle")
        token = page.evaluate("() => localStorage.getItem('token')")
        browser.close()
        return token
```

## 5. Evidence

- Screenshot of the captcha and the solved value
- The login response and token
- The automation script and runtime

## 6. Common Pitfalls

| Pitfall | Fix |
|---|---|
| OCR misreads `+` as `-` | Normalize operators before eval |
| Captcha expires quickly | Solve immediately after page load |
| Login triggers lockout | Use a dedicated test account |
| Headless browser detected | Set a realistic user agent and viewport |

## 7. Test Case

See `test-cases.md` TC-BQ-011.

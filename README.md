# HTTP Cookie Parser

Parse saved `Set-Cookie` header values into cookie name/value and ordered attributes. Each input line is treated as one cookie, so commas inside an `Expires` date are preserved and duplicate cookies or attributes remain distinct. It performs no network requests.

## Requirements

- Python 3.11 or later
- No dependencies or network access

## Usage

```powershell
py http_cookie_parser.py saved-set-cookie-values.txt
Get-Content saved-set-cookie-values.txt -Raw | py http_cookie_parser.py -
```

Provide the value after the `Set-Cookie:` field name, one cookie per CRLF, LF, or CR line. Other Unicode separators are treated as input data and rejected if they make a cookie invalid. Files and stdin accept an optional UTF-8 BOM. Cookie values are checked against RFC 6265's allowed octets, including quoted values. Attribute names are reported with original spelling and a lowercase comparison form. Invalid lines return exit code `2` and include their line number.

## Tests

```powershell
py -3.12 -m unittest discover -s tests -v
py -3.11 -m unittest discover -s tests -v
```

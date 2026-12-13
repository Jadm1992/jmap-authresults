# JMAP Authentication Results for Email

Working repository for `draft-miller-jmap-authresults`, an Internet-Draft extending JMAP for Mail ([RFC 8621](https://www.rfc-editor.org/rfc/rfc8621)) with a server-set `authenticationResults` Email property for SPF, DKIM, and DMARC results.

## Files

- `draft-miller-jmap-authresults-00.md` — Draft source (kramdown-rfc)
- `draft-miller-jmap-authresults-00.xml` — Generated RFCXML
- `draft-miller-jmap-authresults-00.txt` — Rendered plain text
- `draft-miller-jmap-authresults-00.html` — Rendered HTML
- `prototype.py` — Reference implementation
- `test-vectors.json` — Test vectors for the prototype

## Building

Requires [kramdown-rfc](https://github.com/cabo/kramdown-rfc) and [xml2rfc](https://github.com/ietf-tools/xml2rfc):

```sh
kramdown-rfc draft-miller-jmap-authresults-00.md > draft-miller-jmap-authresults-00.xml
xml2rfc --text --html draft-miller-jmap-authresults-00.xml
```

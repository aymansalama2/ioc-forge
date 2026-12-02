# IOC Forge

Offline IOC normalizer for analysts who need consistent, defanged output before sharing indicators in tickets or threat-intelligence feeds.

## Run

~~~powershell
python -m unittest discover -s .
python ioc_forge.py indicators.txt --format json
~~~

Supported types: IPv4, domain, URL, SHA-256, and email. The normalizer trims whitespace, classifies the value, and produces both canonical and defanged forms. It never queries DNS, WHOIS, VirusTotal, or a remote service.

## Example

Input such as hxxps://malicious[.]example/path becomes a canonical URL for local processing and a safe defanged representation for reports.

## License

MIT

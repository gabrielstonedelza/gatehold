# Server pins

What a server was made of when Gatehold first started it, so that a change to it is noticed.

The first time `gatehold wrap` starts a server, it records what it started: the package and version for
`npx` and `uvx`, and the SHA-256 of the program or script. For a remote server the HTTP proxy records the
fingerprint of its TLS certificate. These pins are not enforced until an administrator enforces them
with `PUT /api/pins/{id}`, optionally naming the allowed packages or hosts.

When what is started differs from a pin, Gatehold opens `GH-07.pin_violation`. If the pin is enforced,
`gatehold wrap` does not start the server, and the proxy does not connect to it.

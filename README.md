# Purser

Purser runs periodic vulnerability scans on all container images that are in
use on a host. It lists running containers via the Docker API, then scans
each distinct image using [Trivy](https://trivy.dev/). Aggregated details
are then written to a HTML report.

## Usage

Purser is designed to run as a container itself. It requires a directory
in which to cache vulnerability database files, access to the host's docker
socket (for listing containers and reading images), and a directory to output
the reports.

A simple docker compose file is below.

```yaml
services:
  purser:
    image: ghcr.io/csmith/purser
    restart: unless-stopped
    user: '0' # or some other uid with access to the docker socket
    volumes:
      - cache:/data/cache
      - output:/data/output
      - /var/run/docker.sock:/var/run/docker.sock

volumes:
  cache:
  output:
```

In production enviroments you may want to use a proxy like
[dsp](https://github.com/greboid/dsp) to limit purser to
read-only requests and pulls, and allow it to run as a regular user.

## Options

Purser options should be specified as environment vars. The following options
are available:

| Option      | Description                                             | Default                                              |
|-------------|---------------------------------------------------------|------------------------------------------------------|
| SCAN_PERIOD | How often to scan containers for vulnerabilities        | `12h`                                                |
| OUTPUT_DIR  | Directory to write reports to                           | `/data/output/` (docker) `.data/output/` (otherwise) |
| CACHE_DIR   | Directory to cache vulnerability databases in           | `/data/cache/` (docker) `.data/cache/` (otherwise)   |
| SWARM       | Whether to try and scan all images used in Docker Swarm | `false`                                              |
| LOG_LEVEL   | Minimum log level to output                             | `INFO`                                               |
| LOG_FORMAT  | Format of log output (`TEXT` or `JSON`)                 | `TEXT`                                               |
| DOCKER_HOST | URL to access the Docker API                            | `-`                                                  |

## Reports

After each scan, Purser writes these files to the output directory:

- `index.html`, a report of all vulnerabilities found, grouped by severity,
  and any images with an end-of-life operating system
- an Atom feed for each severity (e.g. `critical.xml`)
- `report.json`, the same results for other tools to process

`report.json` looks like this:

```json
{
  "time": "2026-11-22T09:15:42.123456789Z",
  "purser_version": "v1.4.0",
  "images": [
    {
      "image": "example/app:latest",
      "os": {
        "family": "alpine",
        "version": "3.12.1",
        "support": "end_of_life"
      },
      "containers": [
        { "id": "8f2c...", "name": "app" }
      ]
    }
  ],
  "vulnerabilities": [
    {
      "title": "openssl: Example vulnerability",
      "id": "CVE-2026-12345",
      "description": "A longer description of the vulnerability.",
      "severity": "HIGH",
      "fingerprint": "sha256:...",
      "packages": [
        {
          "name": "libssl3",
          "fixed_version": "3.5.1-r0",
          "installed_version": "3.5.0-r0"
        }
      ],
      "images": ["example/app:latest"],
      "containers": [
        { "id": "8f2c...", "name": "app" }
      ]
    }
  ],
  "scan_errors": [
    {
      "image": "example/other:latest",
      "error": "image scan failed: ...",
      "containers": [
        { "id": "41ab...", "name": "other" }
      ]
    }
  ]
}
```

- `time` is when the scan finished.
- `images` lists every image that was scanned successfully. `support` is
  `end_of_life` if Trivy reports that the distribution no longer supports the
  OS, in which case vulnerabilities may be missing. Otherwise it is `unknown`,
  as Trivy doesn't distinguish supported versions from ones it has no
  end-of-life date for. `family` and `version` are empty if no OS was detected.
- `vulnerabilities` are sorted by severity (`CRITICAL`, `HIGH`, `MEDIUM`,
  `LOW`, then `UNKNOWN`) and then by title. A vulnerability found in several
  images is listed once, with every image, container and affected package
  it was found in. `id` is empty if the vulnerability has no identifier, and
  `fixed_version` is empty if no fix is available.
- `scan_errors` lists images that Purser couldn't scan, with the error.
  The HTML report and the critical feed show these as "Unable to scan image"
  vulnerabilities, but they aren't included in `vulnerabilities`.

## Docker pruning and missing images 

If Purser runs against a docker daemon that prunes its images, the original
image may no longer be available. In this case, Purser will show critical
"Unable to scan image" errors with a message along the lines of:

> Purser was unable to scan the image: image scan failed: scan error: scan failed: failed analysis: unable to get the image's config file: unable to populate: unable to open: failed to initialize the struct from the temporary file: file blobs/sha256/b57acab7ab2fad3c7d8271f95477c8a57461cdb210d1b521ec7b879094bfbb5b not found in tar

As of v1.2.0, Purser will attempt to pull these images (with the exact digest
that is running) and retry the scan. Purser currently has no way to
authenticate to private registries, so this will only work for public images.

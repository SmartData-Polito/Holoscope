# Storage

The controller fetches the recordings of all sensors every 10 minutes, compresses them and sends them to an S3 storage.

```
raw/packets/site=SITE/sensor=NAME/date=YYYY-MM-DD/traffic-TIME.pcapng.zst
raw/dropped/site=SITE/sensor=NAME/date=YYYY-MM-DD/dropped-TIME.pcap.zst
raw/logs/site=SITE/sensor=NAME/date=YYYY-MM-DD/EXPERIMENT-SOURCE-TIME.jsonl.zst
raw/logs/site=SITE/sensor=NAME/date=YYYY-MM-DD/connections-TIME.jsonl.zst
raw/events/site=SITE/sensor=NAME/date=YYYY-MM-DD/SOURCE-DATE.jsonl.zst
raw/files/site=SITE/sensor=NAME/date=YYYY-MM-DD/SHA256.zst
raw/telemetry/site=SITE/sensor=NAME/date=YYYY-MM-DD/telemetry-TIME-NUMBER.jsonl.zst
```

`NAME` is the name of the sensor in the inventory, and `SITE` its place, `holoscope_site`. A sensor that moves to another
place keeps its name and gets a new `holoscope_site`. Both names are `controller` for the telemetry of the controller.

The files in `raw/events` and `raw/logs` have one JSON object on each line. `raw/files` has programs and other files of
attackers, such as the downloads of Cowrie and the uploads to WordPress, named by the checksum of their content before the
compression. [Design](design.md#recordings) describes the content. The packets of all addresses of a sensor are in the same
files: the events `experiment` in `raw/events` state the honeypot of each address, see
[Honeypot of an address](design.md#honeypot-of-an-address).

Each file is one zstd frame with a checksum. `zstd -d FILE` restores the file of the sensor, and
`zstd -d -c FILE | tcpdump -r -` reads a recording without a copy. The releases up to 2.0.1 stored the files without
compression, under the same names without `.zst`.

## Collection

`holoscope-collect` runs on the controller and connects to each sensor over SSH through the control network. Its key
only starts the export program of the sensor. The collector compares the SHA-256 of each file with the sensor and
compresses the file. It decompresses the result once and compares the checksum again. Then the sensor deletes its copy.
The sensors do not compress, so that their processors stay free for the honeypots and the capture. The events of the
current day are in a file that still grows, and the collector fetches it on the next day. An interrupted transfer
continues at the same position.

The files are in `collect_directory`, `/srv/holoscope` by default. `state/NAME.json` in this directory has the result of the
last run. The collector pauses when less than 10 % of the disk is free. It refuses a file of more than 5 GiB, the largest
object of one upload, and the file stays at the sensor.

A sensor under the control of an attacker does not stop the others. The files of one sensor use at most 25 % of the disk
(`collect_sensor_percent`), where a file counts as 4096 bytes or more. Their number is at most 250000
(`collect_sensor_files`). The transfers of one sensor take at most 30 minutes in each round.

The [telemetry](telemetry.md) has a collection and an upload of its own, with a round every minute: the services
`holoscope-collect-telemetry` and `holoscope-upload-telemetry`, which use the same programs. Its files are in `telemetry/`
below `collect_directory`. They stay for one day after their delivery, and those of one machine use at most 5 % of the disk.
The collection of the telemetry continues until 5 % of the disk are free.

A file stays for `upload_keep_days` after its delivery. The disk needs room for the recordings of this time, and the share
of one sensor for its own.

## Upload

`holoscope-upload` sends every file below `raw/` to the storage, under the same name.

1. Create a key with the right to write objects, the only right that the upload uses.
2. Store it on the controller as `/etc/holoscope/s3.env`:

   ```
   AWS_ACCESS_KEY_ID=...
   AWS_SECRET_ACCESS_KEY=...
   ```

3. Set the address of the storage and the buckets in the inventory. The longest beginning of a name decides the bucket:

   ```yaml
   upload_endpoint: https://s3.example.org:443
   upload_buckets: {raw/: recordings, raw/files/: programs, raw/telemetry/: telemetry}
   ```

   If `controller_forbidden` has the network of the storage, add its address and port to `controller_permitted`.
4. Run the playbook again.

| Variable | Content |
|---|---|
| `upload_endpoint` | Address of the storage, `https://HOST:PORT`. Without it the recordings stay on the controller |
| `upload_buckets` | Bucket for the beginning of a name |
| `upload_region` | Region of the signature. Default `default` |
| `upload_keep_days` | Days that a delivered file stays on the controller. Default 7 |

The storage verifies the SHA-256 of each file and returns it. The program records the file as delivered after this answer
and deletes the local copy `upload_keep_days` days later. The first request creates the object only if its name is free
(`If-None-Match`). If the name exists, a second request sends the file on the condition that the ETag of the object is the
MD5 of the file (`If-Match`). The storage then writes the same content again, and the file counts as delivered. If the
content differs, the object and the local file stay and the program reports it.

`/var/lib/holoscope-upload/upload.json` has the result of the last run, and `delivered.db` the list of delivered files with
their checksums. The service fails when a file was not delivered, and tries again after 10 minutes. A file that the storage
fails on does not hold the others, and three failures of the storage in a row end the run.

The storage needs support for `If-None-Match` and `If-Match` in uploads, for SHA-256 checksums, and for objects of 5 GiB in
one request. The ETag of an object that one request wrote must be the MD5 of its content. Ceph meets these requirements.
Object lock in the bucket protects the archive from a stolen key.

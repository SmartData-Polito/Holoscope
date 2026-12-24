"""Access of the agent to the API of the cluster, with the account of its pod.

The account reads the experiments and pods in the namespace of its sensor, and writes the status of these experiments.
K3s forwards the port 6444 of the sensor to the server.
"""
import http.client
import json
import os
import ssl

ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
GROUP = "/apis/holoscope.io/v1"
HONEYPOTS = "?labelSelector=holoscope.io%2Fexperiment"


class Cluster:
    def __init__(self, sensor, host="127.0.0.1", port=6444, account=ACCOUNT, seconds=5):
        self.sensor, self.address, self.account, self.seconds = sensor, (host, port), account, seconds

    def request(self, method, path, body=None):
        """Return the decoded answer. OSError or ValueError: the cluster did not answer or refused."""
        with open(os.path.join(self.account, "token"), encoding="ascii") as f:  # the token changes every hour
            token = f.read().strip()
        context = ssl.create_default_context(cafile=os.path.join(self.account, "ca.crt"))
        connection = http.client.HTTPSConnection(*self.address, timeout=self.seconds, context=context)
        try:
            connection.request(method, path, json.dumps(body) if body is not None else None,
                               {"Authorization": f"Bearer {token}", "Content-Type": "application/merge-patch+json"})
            answer = connection.getresponse()
            content = answer.read()
        except http.client.HTTPException as e:
            raise OSError(f"{type(e).__name__}: {e}") from None
        finally:
            connection.close()
        if answer.status >= 300:
            raise OSError(f"{method} {path}: {answer.status} {content[:200].decode(errors='replace')}")
        return json.loads(content)

    def read(self):
        """Return (experiments, pods) of this sensor. A pod of another sensor is none of them, whatever its label says."""
        return (self.request("GET", f"{GROUP}/namespaces/{self.sensor}/experiments")["items"],
                self.request("GET", f"/api/v1/namespaces/{self.sensor}/pods{HONEYPOTS}&fieldSelector=spec.nodeName%3D{self.sensor}")["items"])

    def report(self, name, status):
        """Write the status of an experiment."""
        self.request("PATCH", f"{GROUP}/namespaces/{self.sensor}/experiments/{name}/status", {"status": status})

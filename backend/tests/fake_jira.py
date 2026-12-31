"""A local fake of the parts of the Jira Cloud REST API v3 the alert tracker uses. It is a test double (no network, no real Jira): it is handed to JiraCloud(session=...) in place of requests.Session.

It can be told to misbehave (HTTP errors, a timeout, a timeout AFTER the issue was created) so the retry, deduplication and recovery rules are exercised against it.
It never stores or echoes the Authorization header's value, only whether it matched the expected one."""
import base64
import json
import re

import requests


class Resp(object):
    def __init__(self, status, body=None, headers=None):
        self.status_code = status
        self.headers = headers or {}
        self._body = body
        self.content = b"" if body is None else json.dumps(body).encode()

    def json(self):
        if self._body is None:
            raise ValueError("no body")
        return self._body


class FakeJira(object):
    def __init__(self, project="TST", user="tester@example.invalid", token="fake-token-for-tests", workflow=None, statuses=("To Do", "In Progress", "Done")):
        self.project, self.user, self.token = project, user, token
        self.issues = {}                  # key -> {"fields": {...}, "status": str, "comments": [...]}
        self.n = 0
        self.statuses = list(statuses)
        # which target statuses can be reached from which: default is "anything to anything except Done -> To Do"
        self.workflow = workflow
        self.script = []                  # list of ("status", code, headers) | ("timeout",) | ("create_then_timeout",) consumed one per request
        self.log = []                     # (method, path) only
        self.auth_ok = True
        self.search_hides_new = 0         # number of searches that do not yet see a just-created issue (search index lag)
        self._fresh = set()
        self.category = {"To Do": "new", "In Progress": "indeterminate", "Done": "done"}

    # -- test controls
    def fail_next(self, code, n=1, retry_after=None):
        for _ in range(n):
            self.script.append(("status", code, {"Retry-After": str(retry_after)} if retry_after is not None else {}))

    def timeout_next(self, n=1):
        self.script += [("timeout",)] * n

    def create_then_timeout(self):
        self.script.append(("create_then_timeout",))

    def move_in_jira(self, key, status):
        self.issues[key]["status"] = status

    def count(self, method, path_part):
        return sum(1 for m, p in self.log if m == method and path_part in p)

    # -- the session interface used by JiraCloud
    def request(self, method, url, headers=None, data=None, timeout=None, allow_redirects=False):
        path = "/" + url.split("//", 1)[1].split("/", 1)[1]
        self.log.append((method, path.split("?")[0]))
        exp = "Basic " + base64.b64encode(("%s:%s" % (self.user, self.token)).encode()).decode()
        if not self.auth_ok or (headers or {}).get("Authorization") != exp:
            return Resp(401, {"errorMessages": ["You are not authenticated"]})
        body = json.loads(data) if data else None
        step = self.script.pop(0) if self.script and not (self.script[0][0] == "create_then_timeout" and not (method == "POST" and path == "/rest/api/3/issue")) else None
        if step and step[0] == "timeout":
            raise requests.exceptions.Timeout("simulated")
        if step and step[0] == "status":
            return Resp(step[1], {"errorMessages": ["simulated failure %d" % step[1]]}, step[2])
        if method == "GET" and path == "/rest/api/3/myself":
            return Resp(200, {"accountId": "acc-1"})
        if method == "POST" and path == "/rest/api/3/search/jql":
            return Resp(200, {"issues": self._search(body["jql"])})
        if method == "POST" and path == "/rest/api/3/issue":
            f = body["fields"]
            if f["project"]["key"] != self.project:
                return Resp(400, {"errorMessages": [], "errors": {"project": "project is required"}})
            if not f.get("issuetype", {}).get("name"):
                return Resp(400, {"errorMessages": [], "errors": {"issuetype": "issue type is required"}})
            self.n += 1
            key = "%s-%d" % (self.project, self.n)
            self.issues[key] = {"fields": f, "status": self.statuses[0], "comments": [], "properties": body.get("properties")}
            self._fresh.add(key)
            if step and step[0] == "create_then_timeout":
                raise requests.exceptions.Timeout("simulated, after the issue was created")
            return Resp(201, {"id": str(self.n), "key": key})
        m = re.match(r"^/rest/api/3/issue/([A-Z0-9_-]+)/transitions$", path)
        if m:
            key = m.group(1)
            if key not in self.issues:
                return Resp(404, {"errorMessages": ["Issue does not exist or you do not have permission to see it."]})
            cur = self.issues[key]["status"]
            reach = [s for s in self.statuses if s != cur and (self.workflow is None or s in self.workflow.get(cur, []))]
            if method == "GET":
                return Resp(200, {"transitions": [{"id": str(100 + self.statuses.index(s)), "to": {"name": s}} for s in reach]})
            tid = int(body["transition"]["id"]) - 100
            if self.statuses[tid] not in reach:
                return Resp(400, {"errorMessages": ["Transition is not valid"]})
            self.issues[key]["status"] = self.statuses[tid]
            return Resp(204)
        m = re.match(r"^/rest/api/3/issue/([A-Z0-9_-]+)/comment$", path)
        if m and method == "POST":
            if m.group(1) not in self.issues:
                return Resp(404, {"errorMessages": ["Issue does not exist"]})
            self.issues[m.group(1)]["comments"].append(body["body"])
            return Resp(201, {"id": "1"})
        return Resp(404, {"errorMessages": ["not found"]})

    def _issue(self, key):
        i = self.issues[key]
        return {"key": key, "fields": {"status": {"name": i["status"], "statusCategory": {"key": self.category.get(i["status"], "indeterminate")}}}}

    def _search(self, jql):
        m = re.search(r'labels = "([^"]+)"', jql)
        if m:
            if self.search_hides_new:
                self.search_hides_new -= 1
                return []
            return [self._issue(k) for k, i in self.issues.items() if m.group(1) in i["fields"].get("labels", [])]
        m = re.search(r"key in \(([^)]*)\)", jql)
        if m:
            return [self._issue(k) for k in m.group(1).split(",") if k in self.issues]
        return []

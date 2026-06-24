import json
import urllib.request
import base64
import os

def load_jira_config():
    config_path = os.path.join(os.path.dirname(__file__), "config.json")
    if os.path.exists(config_path):
        with open(config_path, "r", encoding="utf-8") as cf:
            config = json.loads(cf.read())
            return config.get("jira_domain"), config.get("jira_email"), config.get("jira_api_token")
    return None

def test_roles():
    creds = load_jira_config()
    if not creds:
        print("No creds found")
        return
    domain, email, token = creds
    auth_str = f"{email}:{token}"
    encoded_auth = base64.b64encode(auth_str.encode('utf-8')).decode('utf-8')

    project_key = "AIAUDIT"
    url = f"https://{domain}/rest/api/3/project/{project_key}/role"
    req = urllib.request.Request(url)
    req.add_header("Authorization", f"Basic {encoded_auth}")
    req.add_header("Accept", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            roles = json.loads(response.read().decode('utf-8'))
            print("Project Roles:")
            print(json.dumps(roles, indent=2))
            
            for role_name, role_url in roles.items():
                print(f"\nFetching actors for role '{role_name}' at {role_url}...")
                req_actors = urllib.request.Request(role_url)
                req_actors.add_header("Authorization", f"Basic {encoded_auth}")
                req_actors.add_header("Accept", "application/json")
                with urllib.request.urlopen(req_actors, timeout=10) as resp_act:
                    role_details = json.loads(resp_act.read().decode('utf-8'))
                    actors = role_details.get("actors", [])
                    print(f"Actors count in '{role_name}': {len(actors)}")
                    for actor in actors:
                        print(f" - {actor.get('displayName')} ({actor.get('type')})")
    except Exception as e:
        print("Failed to get roles:", e)
        if hasattr(e, 'read'):
            print(e.read().decode('utf-8'))

if __name__ == '__main__':
    test_roles()

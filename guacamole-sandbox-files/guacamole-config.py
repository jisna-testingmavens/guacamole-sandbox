import requests
import json
from typing import Optional

class GuacamoleClient:
    def __init__(self, base_url: str, username: str = "guacadmin", password: str = "guacadmin"):
        self.base_url = base_url.rstrip('/')
        self.username = username
        self.password = password
        self.auth_token = None
        
    def login(self) -> bool:
        """Authenticate with Guacamole"""
        url = f"{self.base_url}/api/tokens"
        data = f"username={self.username}&password={self.password}"
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        
        try:
            response = requests.post(url, data=data, headers=headers)
            response.raise_for_status()
            result = response.json()
            self.auth_token = result['authToken']
            return True
        except Exception as e:
            print(f"Login failed: {e}")
            return False
    
    def create_vnc_connection(self, name: str, hostname: str, port: int, password: str) -> Optional[str]:
        """Create a VNC connection in Guacamole"""
        if not self.auth_token:
            if not self.login():
                return None
        
        url = f"{self.base_url}/api/session/data/postgresql/connections"
        params = {"token": self.auth_token}
        
        connection_data = {
            "name": name,
            "protocol": "vnc",
            "parameters": {
                "hostname": hostname,
                "port": str(port),
                "password": password,
                "ignore-cert": "true"
            },
            "attributes": {
                "max-connections": "1",
                "max-connections-per-user": "1"
            }
        }
        
        headers = {"Content-Type": "application/json"}
        
        try:
            response = requests.post(url, params=params, json=connection_data, headers=headers)
            response.raise_for_status()
            result = response.json()
            return result['identifier']
        except Exception as e:
            print(f"Failed to create connection: {e}")
            return None
    
    def generate_connection_url(self, connection_id: str) -> str:
        """Generate a URL to access the connection"""
        return f"{self.base_url}/#/client/{connection_id}?token={self.auth_token}"

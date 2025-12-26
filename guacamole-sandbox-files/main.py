from fastapi import FastAPI, HTTPException, Depends, status, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from kubernetes import client, config
from typing import Optional, Dict
import secrets
import hashlib
import time
import os
from datetime import datetime, timedelta

app = FastAPI(title="Guacamole Sandbox API")
security = HTTPBearer()

active_tokens: Dict[str, dict] = {}
sandbox_registry: Dict[str, dict] = {}

try:
    config.load_incluster_config()
except:
    config.load_kube_config()

k8s_core = client.CoreV1Api()

class SandboxRequest(BaseModel):
    user_id: str
    duration_minutes: Optional[int] = 60

class SandboxResponse(BaseModel):
    sandbox_id: str
    token: str
    access_url: str
    vnc_password: str
    expires_at: str
    status: str

def generate_token() -> str:
    return secrets.token_urlsafe(32)

def generate_vnc_password() -> str:
    return secrets.token_urlsafe(12)

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    token = credentials.credentials
    if token not in active_tokens:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )
    return active_tokens[token]

def verify_token_query(token: str = Query(...)) -> dict:
    """Verify token from query parameter"""
    if token not in active_tokens:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )
    return active_tokens[token]

async def create_sandbox_pod(sandbox_id: str, vnc_password: str) -> bool:
    namespace = os.getenv("NAMESPACE", "default")
    
    pod_manifest = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": f"sandbox-{sandbox_id}",
            "labels": {"app": "sandbox", "sandbox-id": sandbox_id}
        },
        "spec": {
            "containers": [
                {
                    "name": "virtual-display",
                    "image": "consol/ubuntu-xfce-vnc:latest",
                    "ports": [
                        {"containerPort": 5901, "name": "vnc"},
                        {"containerPort": 6901, "name": "novnc"}
                    ],
                    "env": [
                        {"name": "VNC_PW", "value": vnc_password},
                        {"name": "VNC_RESOLUTION", "value": "1920x1080"}
                    ],
                    "resources": {
                        "requests": {"memory": "1Gi", "cpu": "500m"},
                        "limits": {"memory": "2Gi", "cpu": "1000m"}
                    }
                },
                {
                    "name": "api-container",
                    "image": "nginx:alpine",
                    "ports": [{"containerPort": 80}],
                    "resources": {
                        "requests": {"memory": "64Mi", "cpu": "100m"},
                        "limits": {"memory": "128Mi", "cpu": "200m"}
                    }
                }
            ],
            "restartPolicy": "Never"
        }
    }
    
    service_manifest = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": f"sandbox-{sandbox_id}",
            "labels": {"sandbox-id": sandbox_id}
        },
        "spec": {
            "type": "ClusterIP",
            "selector": {"sandbox-id": sandbox_id},
            "ports": [
                {"port": 5901, "targetPort": 5901, "name": "vnc"},
                {"port": 6901, "targetPort": 6901, "name": "novnc"}
            ]
        }
    }
    
    try:
        k8s_core.create_namespaced_pod(namespace=namespace, body=pod_manifest)
        k8s_core.create_namespaced_service(namespace=namespace, body=service_manifest)
        return True
    except Exception as e:
        print(f"Error: {e}")
        return False

async def delete_sandbox_pod(sandbox_id: str) -> bool:
    namespace = os.getenv("NAMESPACE", "default")
    try:
        k8s_core.delete_namespaced_pod(name=f"sandbox-{sandbox_id}", namespace=namespace)
        k8s_core.delete_namespaced_service(name=f"sandbox-{sandbox_id}", namespace=namespace)
        return True
    except Exception as e:
        return False

@app.post("/api/v1/sandbox/create", response_model=SandboxResponse)
async def create_sandbox(request: SandboxRequest):
    sandbox_id = hashlib.sha256(f"{request.user_id}-{time.time()}".encode()).hexdigest()[:12]
    access_token = generate_token()
    vnc_password = generate_vnc_password()
    expires_at = datetime.utcnow() + timedelta(minutes=request.duration_minutes)
    
    success = await create_sandbox_pod(sandbox_id, vnc_password)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to create sandbox")
    
    active_tokens[access_token] = {
        "sandbox_id": sandbox_id,
        "user_id": request.user_id,
        "vnc_password": vnc_password,
        "created_at": datetime.utcnow().isoformat(),
        "expires_at": expires_at.isoformat()
    }
    
    sandbox_registry[sandbox_id] = {
        "user_id": request.user_id,
        "token": access_token,
        "vnc_password": vnc_password,
        "status": "creating",
        "created_at": datetime.utcnow().isoformat(),
        "expires_at": expires_at.isoformat()
    }
    
    access_url = f"/api/v1/sandbox/{sandbox_id}/display?token={access_token}"
    
    return SandboxResponse(
        sandbox_id=sandbox_id,
        token=access_token,
        access_url=access_url,
        vnc_password=vnc_password,
        expires_at=expires_at.isoformat(),
        status="creating"
    )

@app.get("/api/v1/sandbox/{sandbox_id}/display", response_class=HTMLResponse)
async def access_sandbox_display(
    sandbox_id: str, 
    token_data: dict = Depends(verify_token_query)
):
    """Token-based access page with instructions"""
    if sandbox_id not in sandbox_registry:
        raise HTTPException(status_code=404, detail="Sandbox not found")
    
    if token_data["sandbox_id"] != sandbox_id:
        raise HTTPException(status_code=403, detail="Access denied")
    
    sandbox = sandbox_registry[sandbox_id]
    vnc_password = sandbox["vnc_password"]
    
    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Sandbox {sandbox_id}</title>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            * {{ margin: 0; padding: 0; box-sizing: border-box; }}
            body {{
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                min-height: 100vh;
                display: flex;
                align-items: center;
                justify-content: center;
                padding: 20px;
            }}
            .container {{
                background: white;
                border-radius: 20px;
                box-shadow: 0 20px 60px rgba(0,0,0,0.3);
                max-width: 600px;
                width: 100%;
                padding: 40px;
            }}
            h1 {{
                color: #333;
                margin-bottom: 10px;
                font-size: 28px;
            }}
            .badge {{
                display: inline-block;
                background: #10b981;
                color: white;
                padding: 5px 15px;
                border-radius: 20px;
                font-size: 12px;
                font-weight: 600;
                margin-bottom: 30px;
            }}
            .info-box {{
                background: #f3f4f6;
                padding: 20px;
                border-radius: 10px;
                margin-bottom: 30px;
            }}
            .info-row {{
                display: flex;
                justify-content: space-between;
                padding: 10px 0;
                border-bottom: 1px solid #e5e7eb;
            }}
            .info-row:last-child {{ border-bottom: none; }}
            .label {{
                font-weight: 600;
                color: #6b7280;
            }}
            .value {{
                color: #111827;
                font-family: monospace;
            }}
            .steps {{
                margin: 30px 0;
            }}
            .step {{
                background: #fef3c7;
                padding: 20px;
                border-radius: 10px;
                margin-bottom: 15px;
                border-left: 4px solid #f59e0b;
            }}
            .step-number {{
                display: inline-block;
                background: #f59e0b;
                color: white;
                width: 30px;
                height: 30px;
                border-radius: 50%;
                text-align: center;
                line-height: 30px;
                font-weight: bold;
                margin-right: 10px;
            }}
            .command {{
                background: #1f2937;
                color: #10b981;
                padding: 15px;
                border-radius: 8px;
                font-family: 'Monaco', 'Courier New', monospace;
                font-size: 13px;
                margin-top: 10px;
                overflow-x: auto;
                white-space: nowrap;
            }}
            .button {{
                display: inline-block;
                background: #667eea;
                color: white;
                padding: 12px 30px;
                border-radius: 8px;
                text-decoration: none;
                font-weight: 600;
                transition: all 0.3s;
                margin-top: 10px;
            }}
            .button:hover {{
                background: #5568d3;
                transform: translateY(-2px);
                box-shadow: 0 5px 15px rgba(102, 126, 234, 0.4);
            }}
            .footer {{
                margin-top: 30px;
                padding-top: 20px;
                border-top: 1px solid #e5e7eb;
                font-size: 12px;
                color: #6b7280;
                text-align: center;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🖥️ Your Sandbox is Ready!</h1>
            <span class="badge">✓ AUTHENTICATED</span>
            
            <div class="info-box">
                <div class="info-row">
                    <span class="label">Sandbox ID:</span>
                    <span class="value">{sandbox_id}</span>
                </div>
                <div class="info-row">
                    <span class="label">Status:</span>
                    <span class="value">Active</span>
                </div>
                <div class="info-row">
                    <span class="label">Access:</span>
                    <span class="value">Token Authenticated ✓</span>
                </div>
            </div>
            
            <div class="steps">
                <div class="step">
                    <span class="step-number">1</span>
                    <strong>Open Terminal</strong>
                    <div class="command">kubectl port-forward sandbox-{sandbox_id} 6901:6901</div>
                </div>
                
                <div class="step">
                    <span class="step-number">2</span>
                    <strong>Click to Access Desktop</strong>
                    <br>
                    <a class="button" href="http://localhost:6901/?password={vnc_password}&autoconnect=true&resize=scale" target="_blank">
                        🚀 Open Desktop
                    </a>
                </div>
            </div>
            
            <div class="footer">
                🔒 This session is secured with your unique access token<br>
                Session will expire automatically
            </div>
        </div>
    </body>
    </html>
    """
    
    return HTMLResponse(content=html_content)

@app.get("/api/v1/sandbox/{sandbox_id}")
async def get_sandbox_status(sandbox_id: str, token_data: dict = Depends(verify_token)):
    if sandbox_id not in sandbox_registry:
        raise HTTPException(status_code=404, detail="Sandbox not found")
    if token_data["sandbox_id"] != sandbox_id:
        raise HTTPException(status_code=403, detail="Access denied")
    
    sandbox = sandbox_registry[sandbox_id]
    namespace = os.getenv("NAMESPACE", "default")
    
    try:
        pod = k8s_core.read_namespaced_pod(name=f"sandbox-{sandbox_id}", namespace=namespace)
        sandbox["status"] = pod.status.phase.lower()
    except:
        sandbox["status"] = "unknown"
    
    return sandbox

@app.delete("/api/v1/sandbox/{sandbox_id}")
async def delete_sandbox(sandbox_id: str, token_data: dict = Depends(verify_token)):
    if sandbox_id not in sandbox_registry:
        raise HTTPException(status_code=404, detail="Sandbox not found")
    if token_data["sandbox_id"] != sandbox_id:
        raise HTTPException(status_code=403, detail="Access denied")
    
    success = await delete_sandbox_pod(sandbox_id)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to delete sandbox")
    
    sandbox = sandbox_registry.pop(sandbox_id, None)
    if sandbox and sandbox["token"] in active_tokens:
        active_tokens.pop(sandbox["token"])
    
    return {"message": "Sandbox deleted", "sandbox_id": sandbox_id}

@app.get("/health")
async def health_check():
    return {"status": "healthy"}

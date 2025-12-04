# Windows Setup Script for Secure Messaging System
# Run this in PowerShell from your project directory

Write-Host "=== Secure Messaging System Setup ===" -ForegroundColor Cyan

# Step 1: Create directory structure
Write-Host "`n[1/5] Creating directory structure..." -ForegroundColor Yellow

$directories = @(
    "app",
    "app\crypto",
    "app\api", 
    "app\security",
    "app\database",
    "app\static",
    "app\static\css",
    "app\static\js",
    "app\templates",
    "tests",
    "attacks",
    "docs",
    "keys"
)

foreach ($dir in $directories) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Write-Host "  Created: $dir" -ForegroundColor Green
}

# Step 2: Create __init__.py files
Write-Host "`n[2/5] Creating __init__.py files..." -ForegroundColor Yellow

$initFiles = @(
    "app\__init__.py",
    "app\crypto\__init__.py",
    "app\api\__init__.py",
    "app\security\__init__.py",
    "app\database\__init__.py",
    "tests\__init__.py"
)

foreach ($file in $initFiles) {
    New-Item -ItemType File -Force -Path $file | Out-Null
    Write-Host "  Created: $file" -ForegroundColor Green
}

# Step 3: Create .gitignore
Write-Host "`n[3/5] Creating .gitignore..." -ForegroundColor Yellow

$gitignore = @"
# Virtual environment
venv/
env/

# Python
__pycache__/
*.pyc
*.pyo
*.pyd
.Python

# Database
*.db
*.sqlite3

# Keys (sensitive!)
keys/

# Environment
.env
.env.local

# IDE
.vscode/
.idea/
*.swp
*.swo

# OS
.DS_Store
Thumbs.db

# Logs
*.log

# Coverage
htmlcov/
.coverage
"@

$gitignore | Out-File -FilePath ".gitignore" -Encoding utf8
Write-Host "  Created: .gitignore" -ForegroundColor Green

# Step 4: Create virtual environment
Write-Host "`n[4/5] Creating virtual environment..." -ForegroundColor Yellow

try {
    py -m venv venv
    Write-Host "  Virtual environment created!" -ForegroundColor Green
} catch {
    Write-Host "  Error creating venv with 'py'. Trying 'python'..." -ForegroundColor Red
    try {
        python -m venv venv
        Write-Host "  Virtual environment created!" -ForegroundColor Green
    } catch {
        Write-Host "  ERROR: Could not create virtual environment." -ForegroundColor Red
        Write-Host "  Please install Python from https://www.python.org/downloads/" -ForegroundColor Red
        Write-Host "  Make sure to check 'Add Python to PATH' during installation!" -ForegroundColor Red
    }
}

# Step 5: Instructions
Write-Host "`n[5/5] Setup complete!" -ForegroundColor Cyan
Write-Host "`n=== NEXT STEPS ===" -ForegroundColor Cyan
Write-Host @"

1. ACTIVATE VIRTUAL ENVIRONMENT:
   .\venv\Scripts\Activate.ps1
   
   If you get a script execution error, run this first (as Administrator):
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

2. INSTALL DEPENDENCIES:
   pip install -r requirements.txt

3. CREATE THE CODE FILES:
   Copy the code from the artifacts into the appropriate files

4. RUN THE SERVER:
   uvicorn app.main:app --reload

5. OPEN BROWSER:
   http://localhost:8000

"@ -ForegroundColor White

Write-Host "=== Files you need to create ===" -ForegroundColor Cyan
Write-Host @"
- requirements.txt
- app/main.py
- app/crypto/aes_gcm.py
- app/crypto/rsa_signature.py
- app/crypto/key_management.py
- app/api/models.py
- app/api/routes.py
- app/security/replay_protection.py
- app/security/rate_limiter.py
- app/database/db.py
- app/templates/index.html
- app/static/css/style.css
- app/static/js/app.js
- tests/test_crypto.py
- attacks/replay_attack.py
- attacks/tampering_attack.py
- attacks/mitm_attack.py
- attacks/dos_attack.py
"@ -ForegroundColor Yellow
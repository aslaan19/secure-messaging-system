const API_BASE = "/api";

async function apiCall(endpoint, method = "GET", data = null) {
  const options = {
    method,
    headers: { "Content-Type": "application/json" },
  };
  if (data) options.body = JSON.stringify(data);

  const response = await fetch(`${API_BASE}${endpoint}`, options);
  const result = await response.json();

  if (!response.ok) {
    throw new Error(result.detail?.error || result.detail || "API Error");
  }
  return result;
}

function showResult(elementId, data, isError = false) {
  const el = document.getElementById(elementId);
  el.textContent =
    typeof data === "object" ? JSON.stringify(data, null, 2) : data;
  el.style.borderLeft = `4px solid ${isError ? "#e74c3c" : "#27ae60"}`;
}

function getCurrentUser() {
  return document.getElementById("currentUser").value;
}

async function loadUsers() {
  try {
    const data = await apiCall("/users");
    const currentUserSelect = document.getElementById("currentUser");
    const recipientSelect = document.getElementById("recipient");

    currentUserSelect.innerHTML = '<option value="">Select user...</option>';
    recipientSelect.innerHTML = '<option value="">Select recipient...</option>';

    data.users.forEach((user) => {
      currentUserSelect.innerHTML += `<option value="${user.username}">${user.username}</option>`;
      recipientSelect.innerHTML += `<option value="${user.username}">${user.username}</option>`;
    });
  } catch (error) {
    alert("Failed to load users: " + error.message);
  }
}

async function createUser() {
  const username = document.getElementById("newUsername").value.trim();
  if (!username) {
    alert("Please enter a username");
    return;
  }

  try {
    await apiCall("/users", "POST", { username });
    alert(`User "${username}" created!`);
    document.getElementById("newUsername").value = "";
    loadUsers();
  } catch (error) {
    alert("Failed: " + error.message);
  }
}

async function sendMessage() {
  const sender = getCurrentUser();
  const recipient = document.getElementById("recipient").value;
  const plaintext = document.getElementById("messageInput").value;

  if (!sender || !recipient || !plaintext) {
    alert("Please fill in all fields");
    return;
  }

  try {
    const result = await apiCall("/messages/send", "POST", {
      sender_username: sender,
      recipient_username: recipient,
      plaintext: plaintext,
    });

    document.getElementById("encryptionDetails").classList.remove("hidden");
    document.getElementById("encryptionOutput").textContent = JSON.stringify(
      {
        message_id: result.id,
        ciphertext: result.ciphertext.substring(0, 50) + "...",
        nonce: result.nonce,
        signature: result.signature.substring(0, 50) + "...",
        timestamp: result.timestamp,
      },
      null,
      2
    );

    document.getElementById("messageInput").value = "";
    alert("Message sent!");
  } catch (error) {
    alert("Failed: " + error.message);
  }
}

async function loadInbox() {
  const user = getCurrentUser();
  if (!user) {
    document.getElementById("inbox").innerHTML =
      '<p class="empty">Select a user</p>';
    return;
  }

  try {
    const data = await apiCall(`/messages/inbox/${user}`);
    const inbox = document.getElementById("inbox");

    if (data.messages.length === 0) {
      inbox.innerHTML = '<p class="empty">No messages</p>';
      return;
    }

    inbox.innerHTML = data.messages
      .map(
        (msg) => `
            <div class="message-item ${msg.is_read ? "" : "unread"}">
                <div class="message-header">
                    <span class="message-sender">From: ${msg.sender}</span>
                    <span>${new Date(msg.created_at).toLocaleString()}</span>
                </div>
                <div><small>Encrypted: ${msg.ciphertext.substring(
                  0,
                  40
                )}...</small></div>
                <div class="message-actions">
                    <button onclick="decryptMessage(${
                      msg.id
                    })">🔓 Decrypt</button>
                </div>
                <pre id="msg-${
                  msg.id
                }" class="result" style="display:none;"></pre>
            </div>
        `
      )
      .join("");
  } catch (error) {
    alert("Failed to load inbox: " + error.message);
  }
}

async function decryptMessage(messageId) {
  const user = getCurrentUser();
  try {
    const result = await apiCall(
      `/messages/${messageId}/decrypt?username=${user}`
    );
    const el = document.getElementById(`msg-${messageId}`);
    el.style.display = "block";
    el.innerHTML = `<strong>Decrypted:</strong> ${result.plaintext}

<strong>Signature Valid:</strong> ${result.signature_valid ? "✅ Yes" : "❌ No"}
<strong>Timestamp:</strong> ${new Date(
      result.timestamp * 1000
    ).toLocaleString()}`;
  } catch (error) {
    alert("Failed to decrypt: " + error.message);
  }
}

function showTab(tabName) {
  document
    .querySelectorAll(".tab")
    .forEach((t) => t.classList.remove("active"));
  event.target.classList.add("active");

  document
    .querySelectorAll(".tab-content")
    .forEach((c) => c.classList.remove("active"));
  document.getElementById(`${tabName}-tab`).classList.add("active");
}

async function manualEncrypt() {
  const user = getCurrentUser();
  const plaintext = document.getElementById("encryptPlaintext").value;

  if (!user || !plaintext) {
    alert("Select a user and enter text");
    return;
  }

  try {
    const result = await apiCall("/encrypt", "POST", {
      plaintext,
      sender_id: user,
    });
    showResult("encryptResult", result);
  } catch (error) {
    showResult("encryptResult", error.message, true);
  }
}

async function manualDecrypt() {
  const user = getCurrentUser();
  const ciphertext = document.getElementById("decryptCiphertext").value;
  const nonce = document.getElementById("decryptNonce").value;
  const timestamp = parseInt(document.getElementById("decryptTimestamp").value);

  if (!user || !ciphertext || !nonce || !timestamp) {
    alert("Fill in all fields");
    return;
  }

  try {
    const result = await apiCall("/decrypt", "POST", {
      ciphertext,
      nonce,
      timestamp,
      user_id: user,
    });
    showResult("decryptResult", result);
  } catch (error) {
    showResult("decryptResult", error.message, true);
  }
}

async function manualSign() {
  const user = getCurrentUser();
  const message = document.getElementById("signMessage").value;

  if (!user || !message) {
    alert("Select a user and enter message");
    return;
  }

  try {
    const result = await apiCall("/sign", "POST", { message, sender_id: user });
    showResult("signResult", result);
  } catch (error) {
    showResult("signResult", error.message, true);
  }
}

async function manualVerify() {
  const message = document.getElementById("verifyMessage").value;
  const signature = document.getElementById("verifySignature").value;
  const sender = document.getElementById("verifySender").value;

  if (!message || !signature || !sender) {
    alert("Fill in all fields");
    return;
  }

  try {
    const result = await apiCall("/verify", "POST", {
      message,
      signature,
      sender_id: sender,
    });
    showResult("verifyResult", {
      ...result,
      status: result.valid ? "✅ SIGNATURE VALID" : "❌ SIGNATURE INVALID",
    });
  } catch (error) {
    showResult("verifyResult", error.message, true);
  }
}

async function loadSecurityLogs() {
  try {
    const data = await apiCall("/security/logs?limit=50");
    const logsDiv = document.getElementById("securityLogs");

    if (data.events.length === 0) {
      logsDiv.innerHTML = '<p class="empty">No security events</p>';
      return;
    }

    logsDiv.innerHTML = data.events
      .map(
        (event) => `
            <div class="log-item ${event.event_type}">
                <strong>[${event.event_type.toUpperCase()}]</strong>
                ${new Date(event.timestamp).toLocaleString()}
                <br>IP: ${event.source_ip || "N/A"}
                ${event.details ? `<br>Details: ${event.details}` : ""}
            </div>
        `
      )
      .join("");
  } catch (error) {
    alert("Failed to load logs: " + error.message);
  }
}

// Initialize on page load
document.addEventListener("DOMContentLoaded", () => {
  loadUsers();
});

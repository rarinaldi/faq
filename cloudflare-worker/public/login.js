(() => {
  const form = document.getElementById("login-form");
  const password = document.getElementById("password");
  const button = document.getElementById("submit");
  const message = document.getElementById("message");

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    message.textContent = "";
    button.disabled = true;
    try {
      const response = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: password.value }),
        credentials: "same-origin",
      });
      const result = await response.json();
      if (!response.ok) {
        message.textContent = result.error || "Accesso non riuscito.";
        password.select();
        return;
      }
      window.location.replace("/");
    } catch {
      message.textContent = "Errore di connessione. Riprova.";
    } finally {
      button.disabled = false;
    }
  });
})();

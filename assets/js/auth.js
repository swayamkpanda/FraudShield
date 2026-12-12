document.addEventListener("DOMContentLoaded", () => {
  const viewport = document.querySelector(".form-viewport");
  const switchBar = document.querySelector(".form-switch");
  const switchButtons = document.querySelectorAll(".switch-button");
  const textSwitches = document.querySelectorAll(".text-switch");
  const title = document.getElementById("formTitle");
  const subtitle = document.getElementById("formSubtitle");

  function setPanel(panel) {
    const isRegister = panel === "register";

    viewport.classList.toggle("show-register", isRegister);
    switchBar.classList.toggle("register-active", isRegister);

    switchButtons.forEach((button) => {
      const active = button.dataset.panel === panel;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", String(active));
    });

    title.textContent = isRegister ? "Create your account." : "Welcome back.";
    subtitle.textContent = isRegister
      ? "Join FraudShield and secure your digital transactions."
      : "Sign in to access your secure workspace.";
  }

  [...switchButtons, ...textSwitches].forEach((button) => {
    button.addEventListener("click", () => {
      setPanel(button.dataset.panel);
    });
  });

 const params = new URLSearchParams(window.location.search);

 const initialPanel =
   params.get("panel") === "register"
     ? "register"
     : window.FRAUDSHIELD_ACTIVE_PANEL || "login";

 setPanel(initialPanel);

  // Keep the panel tall enough for whichever form is visible.
  const resizeViewport = () => {
    const activeForm =
      viewport.querySelector(".show-register .register-form") ||
      (viewport.classList.contains("show-register")
        ? viewport.querySelector(".register-form")
        : viewport.querySelector(".login-form"));

    if (activeForm) {
      viewport.style.height = activeForm.scrollHeight + "px";
    }
  };

  // Measure the visible form after layout.
  const updateHeight = () => {
    const activeForm = viewport.classList.contains("show-register")
      ? viewport.querySelector(".register-form")
      : viewport.querySelector(".login-form");

    if (activeForm) {
      viewport.style.height = activeForm.scrollHeight + "px";
    }
  };

  [...switchButtons, ...textSwitches].forEach((button) => {
    button.addEventListener("click", () => {
      requestAnimationFrame(updateHeight);
    });
  });

  window.addEventListener("resize", updateHeight);
  updateHeight();

  // Password visibility.
  document.querySelectorAll(".password-toggle").forEach((button) => {
    button.addEventListener("click", () => {
      const input = document.getElementById(button.dataset.target);

      if (!input) return;

      const show = input.type === "password";
      input.type = show ? "text" : "password";
      button.textContent = show ? "HIDE" : "SHOW";
      button.setAttribute(
        "aria-label",
        show ? "Hide password" : "Show password",
      );
    });
  });

  // Client-side registration checks.
  const registerForm = document.querySelector(".register-form");

  registerForm.addEventListener("submit", (event) => {
    const password = document.getElementById("registerPassword").value;
    const confirm = document.getElementById("confirmPassword").value;

    if (password.length < 10) {
      event.preventDefault();
      alert("Password must contain at least 10 characters.");
      return;
    }

    if (new TextEncoder().encode(password).length > 72) {
      event.preventDefault();
      alert("Password must not exceed 72 bytes.");
      return;
    }

    if (password !== confirm) {
      event.preventDefault();
      alert("Passwords do not match.");
    }
  });

  // Basic login form validation.
  const loginForm = document.querySelector(".login-form");

  loginForm.addEventListener("submit", (event) => {
    if (!loginForm.reportValidity()) {
      event.preventDefault();
    }
  });
});

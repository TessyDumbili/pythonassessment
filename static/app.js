"use strict";

/*
 * Trinity University
 * Student Support Case Management System
 * COM-7033
 *
 * Client-side enhancements only.
 *
 * Authentication, authorisation, CSRF validation,
 * session expiry, case permissions and database
 * operations must be enforced by Flask.
 */

document.addEventListener("DOMContentLoaded", () => {

    // 1. Prevent accidental double form submissions

    const forms = document.querySelectorAll(
        "form[data-prevent-double-submit]"
    );

    forms.forEach((form) => {

        form.addEventListener("submit", (event) => {

            if (!form.checkValidity()) {
                return;
            }

            if (form.dataset.submitting === "true") {
                event.preventDefault();
                return;
            }

            form.dataset.submitting = "true";

            const submitButton = form.querySelector(
                'button[type="submit"], input[type="submit"]'
            );

            if (submitButton) {

                submitButton.setAttribute(
                    "aria-disabled",
                    "true"
                );

                submitButton.classList.add("is-submitting");

            }

        });

    });


    // for password visibility toggle

    const passwordButtons = document.querySelectorAll(
        "[data-password-toggle]"
    );

    passwordButtons.forEach((button) => {

        const inputId = button.getAttribute(
            "data-password-toggle"
        );

        const passwordInput = document.getElementById(
            inputId
        );

        if (!passwordInput) {
            return;
        }

        button.setAttribute("aria-pressed", "false");

        button.addEventListener("click", () => {

            const isPassword =
                passwordInput.type === "password";

            passwordInput.type = isPassword
                ? "text"
                : "password";

            button.textContent = isPassword
                ? "Hide password"
                : "Show password";

            button.setAttribute(
                "aria-pressed",
                String(isPassword)
            );

        });

    });


    // data character counter

    const countedFields = document.querySelectorAll(
        "[data-character-count]"
    );

    countedFields.forEach((field) => {

        const counterId = field.getAttribute(
            "data-character-count"
        );

        const counter = document.getElementById(
            counterId
        );

        if (!counter) {
            return;
        }

        const updateCounter = () => {

            const currentLength = field.value.length;

            const maximumLength = field.maxLength;

            if (maximumLength > 0) {

                counter.textContent =
                    `${currentLength} of ${maximumLength} characters`;

            } else {

                counter.textContent =
                    `${currentLength} characters`;

            }

        };

        field.addEventListener(
            "input",
            updateCounter
        );

        updateCounter();

    });


    // confirmation for sensitive actions

    const confirmationForms = document.querySelectorAll(
        "form[data-confirm-message]"
    );

    confirmationForms.forEach((form) => {

        form.addEventListener("submit", (event) => {

            const message = form.getAttribute(
                "data-confirm-message"
            );

            if (!message) {
                return;
            }

            const confirmed = window.confirm(message);

            if (!confirmed) {

                event.preventDefault();

            }

        });

    });


    // Dismissible notification messages

    const dismissButtons = document.querySelectorAll(
        "[data-dismiss-alert]"
    );

    dismissButtons.forEach((button) => {

        button.addEventListener("click", () => {

            const alertId = button.getAttribute(
                "data-dismiss-alert"
            );

            const alert = document.getElementById(
                alertId
            );

            if (alert) {

                alert.remove();

            }

        });

    });


    // Set copyright year automatically

    const yearElement = document.getElementById(
        "current-year"
    );

    if (yearElement) {

        yearElement.textContent =
            new Date().getFullYear();

    }


    // mobile navigation

    const navigationButton = document.querySelector(
        "[data-nav-toggle]"
    );

    if (navigationButton) {

        const navigationId =
            navigationButton.getAttribute(
                "aria-controls"
            );

        const navigation = navigationId
            ? document.getElementById(navigationId)
            : null;

        if (navigation) {

            navigationButton.addEventListener(
                "click",
                () => {

                    const isExpanded =
                        navigationButton.getAttribute(
                            "aria-expanded"
                        ) === "true";

                    navigationButton.setAttribute(
                        "aria-expanded",
                        String(!isExpanded)
                    );

                    navigation.hidden = isExpanded;

                }
            );

        }

    }

});
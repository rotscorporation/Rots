"use strict";

function setLang(lang) {
    const paperEs = document.getElementById("paperEs");
    const paperEn = document.getElementById("paperEn");
    const langEs = document.getElementById("langEs");
    const langEn = document.getElementById("langEn");
    const backBtn = document.getElementById("backBtn");
    const printBtn = document.getElementById("printBtn");
    const subTitle = document.getElementById("subTitle");

    if (paperEs) paperEs.style.display = lang === "es" ? "block" : "none";
    if (paperEn) paperEn.style.display = lang === "en" ? "block" : "none";
    if (langEs) langEs.classList.toggle("active", lang === "es");
    if (langEn) langEn.classList.toggle("active", lang === "en");
    if (backBtn) backBtn.textContent = lang === "es" ? "← Explorador" : "← Explorer";
    if (printBtn) printBtn.textContent = lang === "es" ? "Imprimir / PDF" : "Print / PDF";
    if (subTitle) {
        subTitle.textContent = lang === "es"
            ? "Whitepaper Técnico v2.0 — Cero Curvas Elípticas"
            : "Technical Whitepaper v2.0 — Zero Elliptic Curves";
    }
    try {
        localStorage.setItem("rots_lang", lang);
    } catch (_e) {}
}

document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("button[data-lang]").forEach((btn) => {
        btn.addEventListener("click", () => {
            const lang = btn.getAttribute("data-lang");
            if (lang === "es" || lang === "en") setLang(lang);
        });
    });
    const printBtn = document.getElementById("printBtn");
    if (printBtn) {
        printBtn.addEventListener("click", () => window.print());
    }
    try {
        const saved = localStorage.getItem("rots_lang");
        if (saved === "en" || saved === "es") setLang(saved);
    } catch (_e) {}
});

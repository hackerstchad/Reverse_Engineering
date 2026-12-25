# -*- coding: utf-8 -*-
"""Utilitaires de rendu Markdown pour REVERSE_ENGINEERING."""

COLORS = {
    "rouge":  "#FF5555",
    "vert":   "#50FA7B",
    "cyan":   "#8BE9FD",
    "orange": "#FFB86C",
    "violet": "#BD93F9",
    "jaune":  "#F1FA8C",
    "rose":   "#FF79C6",
    "bleu":   "#62D0FF",
    "gris":   "#A9B7C6",
    "blanc":  "#FFFFFF",
}


def c(text, color="cyan", bold=True):
    """Colore un mot important avec une balise HTML compatible Markdown."""
    core = f"**{text}**" if bold else str(text)
    return f'<span style="color:{COLORS[color]}">{core}</span>'


def h(level, title):
    return "\n" + "#" * level + " " + title + "\n"


def code(lang, body):
    return "```" + lang + "\n" + body.rstrip() + "\n```\n"


def table(headers, rows):
    out = []
    out.append("| " + " | ".join(headers) + " |")
    out.append("|" + "|".join(["---"] * len(headers)) + "|")
    for row in rows:
        cleaned = [str(x).replace("|", "\\|").replace("\n", " ") for x in row]
        out.append("| " + " | ".join(cleaned) + " |")
    return "\n".join(out) + "\n"


def note(kind, text):
    mapping = {
        "IMPORTANT": ("rouge", "IMPORTANT"),
        "ATTENTION": ("jaune", "ATTENTION"),
        "METHODE":   ("vert", "METHODE"),
        "THEORIE":   ("violet", "THEORIE"),
        "OUTIL":     ("orange", "OUTIL"),
        "COMMANDE":  ("bleu", "COMMANDE"),
        "LEGAL":     ("rose", "LEGAL"),
        "ASTUCE":    ("cyan", "ASTUCE"),
    }
    color, label = mapping[kind]
    return f"> [{c(label, color)}] {text}\n"

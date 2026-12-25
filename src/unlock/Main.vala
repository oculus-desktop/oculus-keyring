/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

public static int main (string[] args) {
    Intl.setlocale (LocaleCategory.ALL, "");
    return new Keyring.UnlockApp ().run (args);
}

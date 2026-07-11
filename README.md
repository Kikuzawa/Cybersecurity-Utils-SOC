# Cybersecurity-Utils-SOC

Choose your language / Выберите язык:
* [English](#english)
* [Русский](#русский)

---

## English

### Description
A curated collection of scripts, utilities, and cheat sheets for Tier 1 SOC Analysts to streamline log analysis, threat hunting, and incident response.

### Utilities
* **[ntlm_parser.py](./Utils/ntlm_parser.py)**: A utility for deep parsing of NTLMSSP messages (Type 1, 2, 3) from Base64 or HEX. It automatically finds NTLM signatures inside SPNEGO/GSS-API wrappers, decodes flags, extracts usernames, domains, hostnames, and NTLMv2 responses (including NTProofStr). This tool is essential for network traffic analysis and investigating authentication incidents such as Relay or Pass-the-Hash attacks.


![Screenshot NTLM Parse](https://raw.githubusercontent.com/Kikuzawa/Cybersecurity-Utils-SOC/refs/heads/main/Images/Screenshot-NTLM-parser.png)

---

## Русский

### Описание
Набор скриптов, утилит и шпаргалок для аналитиков SOC L1, предназначенный для автоматизации анализа логов, поиска угроз (Threat Hunting) и первичного реагирования.

### Утилиты
* **[ntlm_parser.py](./Utils/ntlm_parser.py)**: Утилита для глубокого разбора NTLMSSP-сообщений (Type 1, 2, 3) из Base64 или HEX. Автоматически находит NTLM-сигнатуры внутри SPNEGO/GSS-API оберток, декодирует флаги, извлекает имена пользователей, домены, имена хостов и NTLMv2-ответы (включая NTProofStr). Незаменимо при анализе сетевого трафика и расследовании инцидентов аутентификации (например, Relay-атак или Pass-the-Hash).


![Скриншот NTLM Parser](https://raw.githubusercontent.com/Kikuzawa/Cybersecurity-Utils-SOC/refs/heads/main/Images/Screenshot-NTLM-parser.png)
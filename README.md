# SecretScanner — поиск секретов в коде и git-истории

[![Tests](https://github.com/whyisomi/secret-scanner/actions/workflows/test.yml/badge.svg)](https://github.com/whyisomi/secret-scanner/actions/workflows/test.yml)

![Пример вывода SecretScanner](docs/terminal.png)


Лёгкая версия «gitleaks на минималках»: находит случайно закоммиченные ключи, токены
и пароли в рабочем дереве или во всей git-истории. Чистый Python (только стандартная
библиотека), секреты в выводе маскируются, код возврата 1 при находках — удобно для CI.

## Что ловит

| Правило | Уровень |
|---|---|
| AWS Access Key ID (`AKIA…`), GitHub/GitLab/Slack/Google/Stripe/SendGrid/Telegram токены | high |
| Блоки `PRIVATE KEY` | high |
| Generic-присваивания: `api_key = "…"`, `password = "…"`, `token = …` (с проверкой энтропии Шеннона) | medium/high |
| JWT-подобные строки, пароли в URL (`scheme://user:pass@host`) | medium |

Плейсхолдеры (`example`, `changeme`, `your-…`, `xxx`) и строки с `# pragma: allowlist secret` игнорируются.

## Запуск

```bash
python3 secret_scanner.py .                     # текущая папка
python3 secret_scanner.py /path/to/repo         # другой каталог
python3 secret_scanner.py . --git-history       # вся история коммитов
python3 secret_scanner.py . --json report.json  # JSON-отчёт
python3 secret_scanner.py . --allowlist allow.txt --soft
```

В allow-файле — подстроки, которые не считать секретами (по одной на строку, `#` — комментарий).

## Пример вывода

```
[HIGH  ] .env:1  AWS Access Key ID  →  AKIA…LE (len=20)
         Отзовите ключ в AWS IAM и перевыпустите; храните ключи в секретах CI/менеджере.

Итого: 1 (high: 1, medium: 0)
```

## Коды возврата

- `0` — секретов не найдено (или задан `--soft`)
- `1` — секреты найдены (для CI-пайплайнов)
- `2` — ошибка (нет пути, не git-репозиторий и т.п.)

## CI-пример (GitHub Actions)

```yaml
- run: python secret_scanner.py . --git-history
```

## Тесты

```bash
python3 -m unittest -v
```

## Ограничения

- Регэкс + энтропия ⇒ возможны ложные срабатывания и пропуски экзотических форматов;
  для продакшна используйте gitleaks/trufflehog.
- Бинарные файлы и файлы > 2 МБ пропускаются; каталоги `.git`, `node_modules`, `.venv` и т.п. — тоже.
- Находка в git-истории означает: **ротировать секрет обязательно** — удаление файла из HEAD историю не чистит.

## Структура

```
secret_scanner.py       — правила, скан дерева и git-истории, CLI
test_secret_scanner.py  — unit + интеграционные тесты (каталог, git-история)
demo_report.json        — пример отчёта (секреты замаскированы)
```


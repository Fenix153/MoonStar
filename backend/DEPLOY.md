# Как залить SemenDlc на Cloudflare — по шагам

Все бесплатно, карта не нужна. Нужны только почта и ~15 минут.
Делается один раз, дальше сайт живет сам и не засыпает.

## Шаг 0. Что должно быть на компе
- Node.js LTS (https://nodejs.org) — ставится как обычная программа.
- Папка проекта (та, где лежат `worker.js`, `wrangler.toml`, `schema.sql`).
- Все команды ниже вводятся в PowerShell **в папке проекта**.
  Как открыть: зайти в папку → клик по адресной строке проводника →
  набрать `powershell` → Enter.

Важно: команды пишем через `node node_modules/...`, а не через `npx`,
потому что PowerShell блокирует `npx`. Так и задумано, это не ошибка.

## Шаг 1. Аккаунт Cloudflare
1. Зайди на https://dash.cloudflare.com/sign-up
2. Зарегистрируйся по почте, подтверди письмо.
3. Больше ничего там нажимать не надо, возвращайся в PowerShell.

## Шаг 2. Вход через терминал
```
node node_modules/wrangler/bin/wrangler.js login
```
Откроется браузер → нажми Allow/Разрешить. В терминале появится
`Successfully logged in`. Если браузер не открылся — скопируй ссылку
из терминала вручную.

## Шаг 3. Создать базу (только для новой установки)
Если база уже создана и в `wrangler.toml` указан `database_id`, шаг 3 и шаг 4
с таблицами пропускай — данные уже на месте. Физическое имя D1 `nightcore`
на сайте нигде не видно.
```
node node_modules/wrangler/bin/wrangler.js d1 create nightcore
```
В выводе будет блок вида:
```
[[d1_databases]]
binding = "DB"
database_name = "nightcore"
database_id = "xxxx-xxxx-xxxx"
```
Скопируй `database_id` и вставь его в файл `wrangler.toml`
вместо слов `PASTE_ID_AFTER_CREATE`. Сохрани файл.

## Шаг 4. Создать таблицы в базе
```
node node_modules/wrangler/bin/wrangler.js d1 execute nightcore --remote --file=schema.sql
```
Должен написать `5 commands executed successfully`.
Если ругается что базы нет — проверь что ID из шага 3 вставлен
правильно и файл сохранен.

## Шаг 5. Залить сайт
```
node node_modules/wrangler/bin/wrangler.js deploy
```
В конце выдаст адрес вида:
```
https://semen.твой-ник.workers.dev
```
Это и есть твой сайт. Открой его — должен открыться как дома.

## Шаг 6. Сразу после заливки (обязательно)
1. Открой `https://твой-адрес.workers.dev/admin.html`
2. Войди `admin` / `admin123`.
3. Вкладка Юзеры → у строки admin кнопка **«Пароль»** → поставь свой.
   Иначе в админку зайдет кто угодно.
4. Выдай ранги своим (fenix, fenkx) если надо — кнопка ранга там же.

## Как обновлять сайт после изменений
1. Поменял что-то в папке `src/` → выполни `node build.js`
   (пересобирает `public/`).
2. Потом `node node_modules/wrangler/bin/wrangler.js deploy`
3. Все, через полминуты обновления в воздухе.
Базу (`d1 execute ... schema.sql`) повторно выполнять НЕ надо —
таблицы уже созданы, данные не сотрутся.

## Свой домен (потом, когда будут деньги)
Cloudflare → Workers → твой воркер → Settings → Domains & Routes →
Add Custom Domain → вводишь купленный домен. Инструкцию дальше
покажет сам Cloudflare. Бесплатный адрес workers.dev при этом
тоже продолжает работать.

## Частые ошибки
- `UnauthorizedAccess` / красные ошибки про ps1 — ты написал `npx`
  вместо полной команды через `node node_modules/...`. Пиши как в гайде.
- `Login failed` — разлогинься и зайди заново:
  `node node_modules/wrangler/bin/wrangler.js logout`
  потом снова `login`.
- `no such table` на сайте — не выполнен шаг 4 (таблицы не созданы).
- `database_id` не тот — сверь с выводом команды из шага 3.
- Сайт открылся, но старый вид — обнови страницу через Ctrl+F5,
  либо подожди минуту после deploy.
- Забыл пароль админа — в базу можно заглянуть командой:
  `node node_modules/wrangler/bin/wrangler.js d1 execute nightcore --remote --command "SELECT login,role FROM users"`
  (пароль так не посмотреть — он шифрован; если потерял доступ,
  проще удалить строку юзера и зарегать заново, ранг выдашь из
  второго админа. Поэтому держи где-то записанным.)

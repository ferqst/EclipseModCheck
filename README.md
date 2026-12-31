# EclipseModCheck v4.3

Локальный read-only анализатор JAR/ZIP-архивов для поиска читов Minecraft и проверки
подозрительных модов. Ничего не запускает и не изменяет проверяемые файлы: только
читает архивы, байткод и метаданные.

## Совместимость

- Windows PowerShell 5.1+ (встроенный C# 5.0, без внешних модулей).
- Целевые версии игры: `1.20 - 1.21.11+` и unobfuscated `26.1 - 26.4+`.
- Различает `Intermediary` (`class_*`, `method_*`) и Mojang-имена, правила
  `Storage` (хранение запрещено) и `Use` (уточнить использование в игре).
- Для проверки флагов/хэндлов `javaw.exe` желателен 64-bit PowerShell и права
  администратора; без них сканирование файлов всё равно работает.

## Состав

- `EclipseModCheck.ps1` - основной анализатор (кодировка UTF-8 BOM, CRLF).
- `signatures.json` - база правил (schema 2), подхватывается автоматически рядом со скриптом.
- `tests/make_fixtures.py` - генератор синтетических фикстур (Python 3, только стандартная библиотека).
- `tests/run_fixtures.ps1` - автотесты на фикстурах.
- `README.md` - этот файл.

## Запуск

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File EclipseModCheck.ps1
```

Режимы после запуска:

1. Автопоиск запущенного Minecraft (папка `mods`).
2. Быстрый проход (`mods + Downloads + Desktop + Temp`).
3. Указать папку вручную (рекурсивный скан, все JAR/ZIP принимаются).
4. Полная проверка всего ПК (все диски, скрытые папки).

Параметры скрипта:

- `-RemoteSignaturesUrl <url>` - источник `signatures.json` (по умолчанию GitHub raw).
- `-MaxThreads <n>` - число потоков скана (по умолчанию 1-4 по числу ядер).
- `-MaxArchiveMB <n>` - лимит размера архива для режима полного скана (по умолчанию 200).
- `-IncludeDevCaches` - не пропускать `.gradle`, `.m2`, `node_modules`, `.git` в режиме [4].

Отчёты сохраняются в `C:\SS`:

- `EclipseCheck_<yyyy-MM-dd_HH-mm-ss>.txt` - краткий отчёт.
- `EclipseCheck_<yyyy-MM-dd_HH-mm-ss>_details.txt` - детальный отчёт (сигнатуры, классы, SHA-256).

## Что нового в v4.3

- Усилен детект реальных читов: добавлены 118 критических сигнатур (`AutoPot`, `Criticals`,
  `AnchorTweaks`, `LegitTotem`, `AutoArmor`, `AutoEat`, `FastPlace`, `Wtap`, `SprintReset`,
  `EndCrystalItemMixin`, `predictCrystals` и другие), клиенты `deltaclient`, `valhalla`, `walhalla`,
  точное правило `delta` без срабатывания на `deltatime`.
- `itemscroller` / `item-scroller` - жёсткий БАН 3.3 по имени, modId и пути внутри архива
  (`HasItemScrollerPath`), включая переименованные JAR вроде `$RK85PMN.jar`.
- Ложные срабатывания устранены по первопричинам:
  - посторонние (не-MC) внешние ZIP: текстовые/путевые CRITICAL и BEHAVIOR смягчаются,
    структурные эвристики обфускации подавляются;
  - серверпаки, ресурспаки и валидные модпаки классифицируются корректно (`АРХИВ`/`МОДПАК`),
    а не как читы;
  - `manifest.json` считается модпак-манифестом только при наличии `"minecraft"` и
    `"modLoaders"` / `minecraftModpack`;
  - вложенные plugin-only JAR и пути `plugins/` дают плагинный контекст: имена модулей
    античитов/фич не считаются читом; `mods/*.jar` и гибриды `mod+plugin` сканируются жёстко;
  - `bobby`, `freelook`, `deltatime`, `response`, `wexample`, `autoclicker` не банятся по имени;
  - `Attach API` учитывается только для кодовых/MC-архивов и не поднимает балл посторонним ZIP,
    ресурспакам и чистым библиотекам;
  - дубликаты и битые `.class` дают балл только кодовым/MC-архивам; скрытые локальные
    заголовки ZIP по-прежнему дают 8/10.
- Отчёты упорядочены:
  - краткий: нумерованные секции `[1]`..`[6]`, у каждой подозрительной записи строки
    `Теги:` и `Правило:`;
  - сортировка подозрительных: `МОД -> МОДПАК -> ПЛАГИН -> JAR/КЛИЕНТ/ЯДРО/НАТИВ/WRAPPER -> АРХИВ`,
    внутри - по баллу (убывание), затем по пути;
  - детальный: `Классификация:`, `Теги:`, `Правило:`, `modId`, блоки `CRITICAL (N)`,
    `Жёсткое поведение (N)`, `Мягкие признаки` (всегда), `Обфускация (N)`,
    `Целостность ZIP (N)`.

## Автотесты

Требуется Python 3 в `PATH` (`python` или `py -3`). Тесты ничего не запускают из фикстур:
создают 47 синтетических архивов во временной папке, запускают анализатор в режиме [3]
и проверяют оба отчёта в `C:\SS`.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\run_fixtures.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File tests\run_fixtures.ps1 -KeepFixtures
powershell -NoProfile -ExecutionPolicy Bypass -File tests\run_fixtures.ps1 -FixtureDir C:\Temp\fixtures -SkipGenerate
```

Ожидаемый итог: `УСПЕХ: все проверки пройдены`, 28 подозрительных и 3 пограничных файла.
Если Python 3 не найден, раннер завершится кодом 2; можно заранее сгенерировать фикстуры
вручную: `python tests\make_fixtures.py C:\Temp\fixtures`, затем запустить с `-SkipGenerate`.

## Формат signatures.json

```json
{
  "schema_version": 2,
  "updated": "2026-12-31",
  "ruleset": "AstrumMC / ECLIPSE (1.20 - 1.21.11+ / 26.1 - 26.4+)",
  "banned_clients_3_2": [],
  "banned_mods_storage_3_3": [],
  "banned_mods_use_only_3_3": [],
  "critical_sigs": [],
  "behavior_sigs": [],
  "obfuscator_sigs": [],
  "api_sigs": [],
  "mobile_emulators": [],
  "allowed_exceptions": []
}
```

- `banned_clients_3_2` - жёсткий БАН 3.2 (10/10) по имени, modId, вложенному JAR.
- `banned_mods_storage_3_3` - БАН 3.3 (9/10), хранение и использование запрещены.
- `banned_mods_use_only_3_3` - хранение допустимо, использование уточняется (7/10).
- `allowed_exceptions` - имена, которые не банятся только по имени.
- `critical_sigs` - имена чит-модулей/пакетов в классах и путях.
- `behavior_sigs`, `obfuscator_sigs`, `api_sigs` - поведенческие, обфускационные и API-сигнатуры.
- Встроенные в `EclipseModCheck.ps1` списки синхронизированы с JSON; при наличии
  `signatures.json` рядом со скриптом используются данные JSON.

## Ограничения

- Сканирование только читает файлы; подозрительные файлы не запускаются и не удаляются.
- Проверка `javaw.exe` (аргументы запуска, открытые JAR, переменные окружения Java) выполняется
  только по запросу и требует прав для чтения другого процесса.
- Результат по подозрительным файлам - основание для ручной проверки, а не приговор:
  смотрите теги, правило, классификацию и блоки детального отчёта.
- Сетевой запрос к Modrinth и загрузка `signatures.json` выполняются только для чтения;
  без сети анализатор работает на встроенных списках и локальном JSON.

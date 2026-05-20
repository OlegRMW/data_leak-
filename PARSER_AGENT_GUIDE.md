# Гайд для ИИ-агента по текущему парсеру утечек ПДн

Этот документ описывает, как сейчас устроен парсер в директории `Отправка`, какие данные он извлекает, какие промежуточные и итоговые JSON/CSV/MD артефакты формирует, какие фичи доступны на выходе и где лучше вносить будущие правки.

Главная идея решения: не вывести все файлы, где встречаются персональные данные, а выделить ограниченный набор файлов, которые выглядят как высоковероятные утечки или приоритетные объекты ручной проверки. Поэтому pipeline состоит из четырех крупных этапов: извлечение текста, поиск ПДн, построение признаков, риск-классификация с контекстной фильтрацией.

## Быстрая карта проекта

Рабочая директория проекта:

```text
Отправка/
  main.py
  src/
    config.py
    models.py
    scanner.py
    text_extraction/
      dispatcher.py
      text_files.py
      structured_files.py
      office_files.py
      pdf_files.py
      html_files.py
      image_files.py
      docling_extractor.py
    pii_detection/
      patterns.py
      detector.py
      validators.py
      dictionaries.py
      name_filters.py
      table_analyzer.py
    risk/
      document_type.py
      classifier.py
    output/
      writers.py
      reports.py
    utils/
      text.py
      quality.py
      file_id.py
      logging.py
  output/
    extracted_texts/
    pii_findings/
    reports/
    logs/
```

Ключевые файлы для будущих правок:

| Задача | Файл |
|---|---|
| Добавить/убрать поддерживаемые расширения | `src/config.py` |
| Изменить обход файлов и правила пропуска | `src/scanner.py` |
| Изменить порядок экстракторов текста | `src/text_extraction/dispatcher.py` |
| Улучшить чтение PDF | `src/text_extraction/pdf_files.py` |
| Улучшить чтение DOCX/DOC/RTF/XLS/XLSX | `src/text_extraction/office_files.py` |
| Улучшить чтение CSV/JSON/Parquet | `src/text_extraction/structured_files.py` |
| Улучшить OCR изображений | `src/text_extraction/image_files.py` |
| Изменить regex-паттерны ПДн | `src/pii_detection/patterns.py` |
| Изменить основную логику детекта ПДн | `src/pii_detection/detector.py` |
| Изменить валидаторы ИНН/СНИЛС/карт | `src/pii_detection/validators.py` |
| Изменить словарные категории и контекстные слова | `src/pii_detection/dictionaries.py` |
| Улучшить фильтр ФИО | `src/pii_detection/name_filters.py` |
| Улучшить признаки по таблицам | `src/pii_detection/table_analyzer.py` |
| Изменить определение типа документа | `src/risk/document_type.py` |
| Изменить риск-скоринг и попадание в отчет | `src/risk/classifier.py` |
| Изменить JSON/CSV/Markdown отчеты | `src/output/reports.py` |

## Команда запуска

Основной вход:

```powershell
python main.py --input-dir "share/share/Документы партнеров" --output-dir output
```

Параметры CLI задаются в `main.py`:

| Параметр | Значение по умолчанию | Что делает |
|---|---:|---|
| `--input-dir` | обязательный | Корневая папка для рекурсивного сканирования |
| `--output-dir` | `output` | Куда писать тексты, PII JSON, отчеты и логи |
| `--ocr` | включено | Включает OCR для изображений и сканированных PDF |
| `--no-ocr` | выключено | Принудительно отключает OCR |
| `--max-file-size-mb` | `100.0` | Пропускает файлы больше лимита |
| `--max-rows` | `50000` | Максимум строк для больших таблиц |

Важно: если установлен `docling`, парсер сначала пытается использовать его для PDF/Office/HTML. На Windows в пути с кириллицей `docling_parse` может падать на внутренних ресурсах. Это не ломает основной pipeline, потому что есть fallback-экстракторы, но может засорять stderr. Если нужно стабильно запускать без `docling`, его можно удалить из venv или запускать проект из пути без кириллицы.

## Главный pipeline

Основная логика находится в `main.py`.

Для каждого файла выполняется следующая цепочка:

```text
scan_files
  -> extract_text
  -> write_extracted_text
  -> detect_pii
  -> analyze_table_file
  -> write_pii_findings
  -> detect_document_type
  -> classify_risk
  -> if include_in_report: add to final report rows
  -> write_reports at the end
```

Порядок важен:

1. Сначала создается `FileRecord`.
2. Затем извлекается текст и метаданные извлечения.
3. Затем по тексту ищутся ПДн.
4. Для табличных файлов дополнительно запускается анализ строк и колонок.
5. Затем определяется тип документа.
6. Затем считается риск.
7. В финальный отчет попадают только файлы с `risk.include_in_report == True`.

## Модели данных

Все основные dataclass-структуры описаны в `src/models.py`.

### `FileRecord`

Представляет файл на диске.

```python
FileRecord(
    path: Path,
    relative_path: str,
    extension: str,
    size_bytes: int,
    modified_at: float | None,
    status: str,
    error: str | None,
)
```

`status` может быть:

| Статус | Смысл |
|---|---|
| `pending` | файл прошел первичный scanner и будет обработан |
| `skipped` | файл пропущен scanner-ом или экстрактором |

### `ExtractionResult`

Результат извлечения текста.

```python
ExtractionResult(
    text: str,
    status: str,
    metadata: dict,
    warnings: list[str],
)
```

`metadata` содержит сведения об экстракторе: например `extractor`, `pages`, `encoding`, `rows_read`, `ocr_used`, `sheets`.

### `PIIResult`

Промежуточная карточка найденных ПДн.

```python
PIIResult(
    file_path: str,
    relative_path: str,
    file_format: str,
    categories: dict[str, CategoryFinding],
    features: dict[str, Any],
    metadata: dict[str, Any],
)
```

Именно `PIIResult` сохраняется в `output/pii_findings/*.json`.

### `CategoryFinding`

Хранит результат по одной категории ПДн.

```python
CategoryFinding(
    count: int,
    samples_masked: list[str],
)
```

`samples_masked` содержит до трех замаскированных примеров. Полные значения ПДн в JSON не сохраняются.

### `RiskResult`

Результат финального скоринга.

```python
RiskResult(
    score: int,
    level: str,
    include_in_report: bool,
    reasons: list[str],
    recommendation: str,
)
```

`include_in_report` решает, попадет ли файл в `final_report`.

## Сканирование файлов

Сканирование реализовано в `src/scanner.py`.

Поддерживаемые расширения задаются в `src/config.py`:

```python
TEXT_EXTENSIONS = {".txt", ".md", ".log"}
STRUCTURED_EXTENSIONS = {".csv", ".json", ".parquet"}
OFFICE_EXTENSIONS = {".docx", ".doc", ".rtf", ".xlsx", ".xls"}
PDF_EXTENSIONS = {".pdf"}
HTML_EXTENSIONS = {".html", ".htm"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".gif"}
VIDEO_EXTENSIONS = {".mp4", ".avi", ".mov", ".mkv", ".webm", ".mpeg", ".mpg"}
```

Особенность: `VIDEO_EXTENSIONS` перечислены, но видео сейчас намеренно пропускается в `scanner.py`:

```python
elif extension in VIDEO_EXTENSIONS:
    record.status = "skipped"
    record.error = "Video files are intentionally skipped"
```

Файл также пропускается, если:

- имя начинается с `~$`, то есть это временный Office lock-файл;
- расширение не входит в `SUPPORTED_EXTENSIONS`;
- размер больше `--max-file-size-mb`;
- не удалось получить `stat`.

## Извлечение текста

Диспетчер извлечения текста находится в `src/text_extraction/dispatcher.py`.

Общая стратегия:

1. Для Office/PDF/HTML сначала попробовать `docling`.
2. Если `docling` не дал нормальный текст, использовать fallback по расширению.
3. Для PDF дополнительно отбрасывать явно испорченный OCR-текст `docling` через `is_probably_garbled_ocr`.
4. Вернуть `ExtractionResult`.

### Порядок выбора экстрактора

```text
TEXT_EXTENSIONS       -> extract_text_file
STRUCTURED_EXTENSIONS -> extract_structured
OFFICE_EXTENSIONS     -> extract_office
PDF_EXTENSIONS        -> extract_pdf
HTML_EXTENSIONS       -> extract_html
IMAGE_EXTENSIONS      -> extract_image
```

### Текстовые файлы

Файл: `src/text_extraction/text_files.py`.

Пробуются кодировки:

```text
utf-8
utf-8-sig
cp1251
latin-1
```

Если строгие кодировки не подошли, используется `latin-1` с `errors="ignore"`.

После чтения текст нормализуется:

- удаляются `\x00`;
- схлопываются пробелы и табы;
- схлопываются лишние пустые строки;
- текст обрезается до `5_000_000` символов.

### CSV/JSON/Parquet

Файл: `src/text_extraction/structured_files.py`.

CSV:

- пробует несколько кодировок;
- пытается определить delimiter через `csv.Sniffer`;
- читает максимум `max_rows`;
- строки превращает в текст вида `cell | cell | cell`.

JSON:

- загружает JSON;
- рекурсивно проходит dict/list/scalar;
- собирает ключи и значения;
- ограничивается `max_items`.

Parquet:

- требует `pandas` и backend вроде `pyarrow`;
- читает весь parquet, затем берет `head(max_rows)`, если строк больше лимита;
- в текст пишет строку `COLUMNS: ...` и затем значения строк.

### Office

Файл: `src/text_extraction/office_files.py`.

DOCX:

- использует `python-docx`;
- читает параграфы;
- читает таблицы;
- таблицы добавляет в текст с маркером `TABLE N`;
- ячейки объединяет через ` | `.

RTF:

- использует `striprtf`;
- читает файл как UTF-8 с игнорированием ошибок.

XLS/XLSX:

- использует `pandas.read_excel`;
- читает все листы как `sheet_name=None`;
- `header=None`, то есть первая строка не считается заголовком;
- максимум `max_rows` на лист;
- собирает `metadata["sheets"]`;
- собирает до 200 коротких значений в `metadata["columns_or_cells"]`.

DOC:

- пытается использовать `textract`;
- если `textract` не установлен, файл будет `skipped`.

### PDF

Файл: `src/text_extraction/pdf_files.py`.

Порядок:

1. `pdfplumber`
2. `pypdf`
3. OCR через `pypdfium2 + pytesseract`, если `use_ocr=True`

`pdfplumber`:

- открывает PDF;
- проходит по страницам;
- берет `page.extract_text()`.

`pypdf`:

- открывает через `PdfReader`;
- берет `page.extract_text()`.

OCR:

- рендерит каждую страницу через `pypdfium2`;
- масштаб рендера `scale=2.5`;
- прогоняет через `pytesseract.image_to_string`;
- сначала `lang="rus+eng"`, потом fallback на `rus`.

Если текстовый слой пустой и OCR не дал текста, возвращается `ExtractionResult` со статусом `ok`, пустым текстом и `metadata["possible_scanned_pdf"] = True`. Это важно для риск-скоринга: сканированный PDF без текста сам по себе может получить дополнительный риск, если есть чувствительные признаки.

### HTML

Файл: `src/text_extraction/html_files.py`.

Порядок:

1. Сначала файл читается как обычный текст.
2. Если доступен `BeautifulSoup`, удаляются `script`, `style`, `noscript`.
3. Текст извлекается через `soup.get_text("\n")`.

### Изображения

Файл: `src/text_extraction/image_files.py`.

Если OCR выключен:

```python
ExtractionResult("", "ok", metadata={"extractor": "image", "ocr_used": False})
```

Если OCR включен:

- изображение открывается через `PIL.Image`;
- в metadata пишутся `image_size`, `image_mode`;
- OCR пробует языки:
  - `rus+eng`
  - `rus`
  - `eng`
  - default language

## Нормализация и качество текста

Файл: `src/utils/text.py`.

`normalize_text`:

- заменяет `\x00` на пробел;
- схлопывает пробелы/табы/служебные символы;
- схлопывает 3+ переводов строк до двух;
- обрезает края.

`truncate_text`:

- ограничивает текст `5_000_000` символов.

Файл: `src/utils/quality.py`.

`is_probably_garbled_ocr` пытается распознать испорченный OCR, особенно когда русские PDF распознаны как смесь латиницы, цифр и кириллицы. Сейчас эта проверка применяется к результату `docling` для PDF.

## Извлечение персональных данных

Основной вход: `detect_pii(record, text, extraction_metadata)` в `src/pii_detection/detector.py`.

На вход подается:

- `FileRecord`;
- извлеченный текст;
- metadata экстрактора.

На выходе создается `PIIResult`.

### Общая схема `detect_pii`

```text
1. Создать PIIResult с file_path, relative_path, file_format, metadata.extraction.
2. Пройти по PATTERNS из patterns.py.
3. Для отдельных категорий применить валидаторы/фильтры.
4. Добавить regex-находки через add_matches.
5. Отдельно найти паспортные данные с контекстом.
6. Отдельно найти даты рождения с контекстом.
7. Найти словарные категории через KEYWORDS.
8. Построить features через build_pii_features.
9. Вернуть PIIResult.
```

### Regex-категории

Файл: `src/pii_detection/patterns.py`.

Сейчас есть такие regex-категории:

| Категория | Что ищет | Особенности |
|---|---|---|
| `email` | Email-адреса | Простой regex на `name@domain.zone` |
| `phone` | Российские телефоны | `+7`, `8`, формат со скобками, контекст `телефон/phone/mobile` |
| `passport_rf` | 10 цифр паспорта РФ | Формат `dddd dddddd`; есть фильтр против ИНН |
| `snils` | СНИЛС | 11 цифр с `-`/пробелами; валидируется контрольная сумма |
| `inn` | ИНН | 10 или 12 цифр; валидируется контрольная сумма |
| `bank_card` | Банковская карта | 16 цифр с пробелами/дефисами; валидируется Луном |
| `bik` | БИК | Только с контекстом `БИК` или `BIK` |
| `bank_account` | Расчетный/лицевой счет | 20 цифр с контекстом `р/с`, `счет`, `расчетный счет`, `лицевой счет` |
| `cvv` | CVV/CVC | 3 цифры с контекстом `CVV`, `CVC`, `код безопасности` |
| `mrz` | Машиносчитываемая зона | Начинается с `P<`, `ID`, `I<` |
| `full_name` | Русское ФИО | Regex + фильтр имен/фамилий/отчеств |

### Контекстные паспортные данные

Помимо generic regex `passport_rf`, есть `PASSPORT_CONTEXT_PATTERNS`.

Они ловят случаи вроде:

```text
паспорт ... серия 4510 ... номер 123456
4510 ... № 123456 ... паспорт
серия 4510 ... номер 123456
```

Это нужно, потому что простой 10-значный паттерн конфликтует с ИНН юридических лиц. Текущая логика такая:

- generic `passport_rf` сначала находит 10-значные кандидаты;
- затем `filter_generic_passport_matches` удаляет те, которые проходят контрольную сумму ИНН;
- после этого `find_contextual_passports` добавляет паспортные данные, найденные именно в паспортном контексте.

Практический эффект: `7736681418` будет `inn`, но не будет `passport_rf`. А текст `паспорт серия 4510 номер 123456` останется `passport_rf`, даже если случайно похож на другой числовой идентификатор.

### Контекстные даты рождения

`BIRTH_DATE_CONTEXT_PATTERNS` ищет дату рождения только рядом с контекстными словами:

```text
дата рождения
дата_рождения
д.р.
родился
родилась
год рождения
birth date
date of birth
dob
born
```

Формат даты:

```text
dd.mm.yyyy
dd/mm/yyyy
dd-mm-yyyy
```

Год ограничен `19xx` или `20xx`.

Важно: обычные даты договоров/счетов не должны автоматически становиться `birth_date`, если рядом нет контекста рождения.

### Словарные категории

Файл: `src/pii_detection/dictionaries.py`.

`KEYWORDS` добавляет категории по вхождениям слов в тексте и пути файла.

Текущие словарные категории:

| Категория | Примеры слов |
|---|---|
| `address` | `адрес`, `зарегистрирован`, `проживает`, `улица`, `дом`, `квартира` |
| `birth_place` | `место рождения`, `родился в`, `родилась в` |
| `driver_license` | `водительское удостоверение`, `водительские права`, `в/у`, `driver license` |
| `biometric` | `отпечаток`, `биометрия`, `радужная оболочка`, `голосовой образец`, `распознавание лица` |
| `health` | `диагноз`, `медицинская карта`, `анализ`, `инвалидность`, `полис омс`, `больничный`, `анамнез` |
| `religion` | `вероисповедание`, `религия`, `религиозные убеждения` |
| `political_views` | `политические взгляды`, `партийность`, `член партии`, `политическая партия` |
| `nationality` | `национальность`, `этническая принадлежность` |
| `race` | `расовая принадлежность`, `раса` |

Особенность: словари сейчас работают через простое `lower_text.count(keyword.lower()) + lower_path.count(keyword.lower())`. Это быстро, но может давать ложные срабатывания. Например слово `анализ` может означать медицинский анализ, а может означать аналитический отчет. Улучшать это лучше через контекстные правила, negative keywords или классификатор документа.

### Валидация значений

Файл: `src/pii_detection/validators.py`.

`luhn_check(value)`:

- используется для `bank_card`;
- принимает номера длиной от 13 до 19 цифр;
- проверяет алгоритм Луна.

`validate_snils(value)`:

- удаляет все нецифры;
- требует 11 цифр;
- отбрасывает повтор одной цифры;
- проверяет контрольную сумму СНИЛС.

`validate_inn(value)`:

- поддерживает 10-значный ИНН юридического лица;
- поддерживает 12-значный ИНН физического лица;
- проверяет контрольные цифры.

В `metadata.validation` сохраняется статистика:

```json
"validation": {
  "inn": {
    "candidates": 3,
    "valid": 1,
    "rejected": 2
  }
}
```

### Фильтрация ФИО

Файл: `src/pii_detection/name_filters.py`.

Сначала regex `full_name` находит последовательности из двух или трех русских слов с заглавной буквы. Затем `filter_full_name_matches` применяет фильтр.

Для 2 слов принимается:

```text
имя + фамилия
или
фамилия + имя
```

Для 3 слов принимается:

```text
фамилия + имя + отчество
```

Фильтр использует:

- список частых русских имен `COMMON_FIRST_NAMES`;
- стоп-слова `FULL_NAME_STOPWORDS`;
- суффиксы отчеств `PATRONYMIC_SUFFIXES`;
- суффиксы фамилий `SURNAME_SUFFIXES`.

Ограничение: редкие имена или фамилии без известных суффиксов могут не определиться. Зато резко снижается шум от заголовков и формальных фраз.

### Добавление находок и маскирование

Функция `add_matches` в `detector.py`:

- удаляет пустые значения;
- дедуплицирует значения внутри категории;
- считает `count`;
- сохраняет до 3 примеров в `samples_masked`;
- если категория уже была, объединяет samples и обновляет count.

Маскирование делает `mask_value`:

| Категория | Формат маски |
|---|---|
| `email` | первые 2 символа local-part + `***@domain` |
| `phone`, `passport_rf`, `snils`, `inn`, `bank_card`, `bank_account`, `bik`, `cvv`, `birth_date` | первые 2 и последние 2 цифры |
| `full_name` | первая буква каждого слова + `***` |
| прочее | первые 2 символа + `***` + последний символ |

Полные значения ПДн в JSON не сохраняются. Это важно для этической части кейса.

## Фичи ПДн на уровне документа

Фичи строятся в `build_pii_features` внутри `src/pii_detection/detector.py`.

Они сохраняются в каждом `output/pii_findings/*.json` и затем переносятся в `final_report.json` для файлов, попавших в итоговый отчет.

Текущие фичи:

```json
"features": {
  "has_passport_and_snils": false,
  "has_card_and_phone": false,
  "has_full_identity_bundle": false,
  "unique_persons": 0,
  "pdn_density": 1.207
}
```

### `has_passport_and_snils`

```python
{"passport_rf", "snils"} <= categories
```

`true`, если в документе одновременно есть паспорт РФ и СНИЛС.

Интерпретация: сильный признак идентифицирующего набора данных. Сам по себе может быть легитимен в кадровом/договорном контексте, но в случайном скане, выгрузке или личной подборке резко повышает подозрительность.

### `has_card_and_phone`

```python
{"bank_card", "phone"} <= categories
```

`true`, если есть банковская карта и телефон.

Интерпретация: платежный + контактный набор. В сочетании с CVV, ФИО, скриншотом или неформальным названием файла должен считаться высокорисковым.

### `has_full_identity_bundle`

Сейчас это составной boolean.

Условие:

```python
"full_name" in categories
and (
    {"passport_rf", "snils"} <= categories
    or (has_strong_id and has_contact_or_demographic)
    or len(categories & identity_categories) >= 4
)
```

Где:

```python
identity_categories = {
    "passport_rf",
    "snils",
    "inn",
    "birth_date",
    "address",
    "phone",
    "email",
    "bank_card",
}
```

`has_strong_id`:

```python
bool(categories & {"passport_rf", "snils", "inn"})
```

`has_contact_or_demographic`:

```python
bool(categories & {"birth_date", "address", "phone", "email"})
```

Интерпретация: документ похож на карточку человека или набор для полной идентификации, если есть ФИО и либо паспорт+СНИЛС, либо сильный идентификатор плюс контакт/демография, либо четыре разные идентифицирующие категории.

### `unique_persons`

Количество уникальных ФИО после нормализации:

```python
normalize_person_name(item)
```

Нормализация:

- схлопывает пробелы;
- lower-case;
- заменяет `ё` на `е`.

Важно: это не полноценный подсчет людей. Это количество уникальных строк ФИО, прошедших фильтр.

### `pdn_density`

Плотность ПДн:

```python
total_findings / (len(text) / 1000)
```

Округляется до 3 знаков.

Интерпретация:

- высокая плотность в коротком документе часто говорит о скане паспорта, анкете, карточке, расписке, дампе или таблице;
- низкая плотность в большом официальном PDF может быть нормой.

Ограничение: `total_findings` для словарных категорий может считаться по количеству вхождений слов, а не по количеству реальных сущностей. Например `address=96` может означать много повторений слова `адрес`, а не 96 разных адресов.

## Табличный анализ

Файл: `src/pii_detection/table_analyzer.py`.

Запускается только для:

```python
TABLE_EXTENSIONS = {".csv", ".xlsx", ".xls", ".parquet"}
```

JSON не включен в `TABLE_EXTENSIONS`, хотя в риск-скоринге `.json` считается `table_like`. Если нужно глубокое построчное исследование JSON, это отдельная точка улучшения.

### Что делает `analyze_table_file`

1. Читает таблицу в pandas DataFrame.
2. Для каждого листа/таблицы приводит значения к строкам.
3. Анализирует колонки через `analyze_columns`.
4. Анализирует каждую строку через `detect_pii`.
5. Считает агрегаты.

### Поля `table_analysis`

`table_analysis` добавляется в:

- `pii_result.metadata["table_analysis"]`;
- `output/pii_findings/*.json`;
- `output/reports/final_report.json` для файлов, попавших в отчет.

Структура:

```json
"table_analysis": {
  "status": "ok",
  "rows_total_known": 1000,
  "rows_analyzed": 1000,
  "columns_total": 12,
  "sheets": ["Sheet1"],
  "rows_with_pii": 120,
  "rows_with_sensitive_pii": 40,
  "rows_with_sensitive_combo": 25,
  "category_row_counts": {
    "full_name": 100,
    "phone": 80
  },
  "row_combinations": {
    "address+full_name+phone": 20
  },
  "pii_columns": {
    "phone": ["Sheet1:3"]
  },
  "sensitive_columns": ["Sheet1:0", "Sheet1:3"],
  "warnings": []
}
```

### `rows_with_pii`

Количество строк, где `detect_pii` нашел хотя бы одну категорию ПДн.

### `rows_with_sensitive_pii`

Количество строк, где есть хотя бы одна категория из `SENSITIVE_CATEGORIES`.

`SENSITIVE_CATEGORIES` задается в `src/config.py`:

```python
{
    "passport_rf",
    "snils",
    "inn",
    "driver_license",
    "mrz",
    "bank_card",
    "bank_account",
    "bik",
    "cvv",
    "biometric",
    "health",
    "religion",
    "political_views",
    "nationality",
    "race",
}
```

Важно: сейчас `inn` и `bik` считаются sensitive. Для юридических лиц это может быть слишком агрессивно, потому что ИНН/БИК организаций часто публичны. Будущему агенту стоит учитывать контекст: ИНН 10 цифр для юрлиц и ИНН 12 цифр для физлиц имеют разную чувствительность.

### `rows_with_sensitive_combo`

Количество строк, где `is_sensitive_row_combo(categories)` вернул `True`.

Логика:

```python
if "full_name" in categories and categories & SENSITIVE_CATEGORIES:
    return True
if len(categories & SENSITIVE_CATEGORIES) >= 2:
    return True
return len(categories & IDENTIFIER_CATEGORIES) >= 3
```

`IDENTIFIER_CATEGORIES`:

```python
{
    "full_name",
    "passport_rf",
    "snils",
    "inn",
    "phone",
    "email",
    "address",
    "birth_date",
    "bank_card",
}
```

Интерпретация: строка подозрительна, если содержит ФИО + чувствительную категорию, либо две чувствительные категории, либо три идентифицирующие категории.

### `category_row_counts`

Счетчик, в скольких строках встречалась каждая категория. Это не количество самих значений, а количество строк с категорией.

### `row_combinations`

Топ-50 сочетаний идентифицирующих категорий в строках с sensitive combo.

Пример:

```json
"full_name+inn+phone": 18
```

### `pii_columns`

Какие колонки похожи на PII-колонки. Сейчас имя колонки формируется как:

```python
f"{sheet_name}:{column_label}"
```

Так как Excel читается с `header=None`, `column_label` часто будет числовым индексом: `0`, `1`, `2`.

### `sensitive_columns`

Колонки, где нашлись категории из `SENSITIVE_CATEGORIES` или `IDENTIFIER_CATEGORIES`.

## Определение типа документа

Файл: `src/risk/document_type.py`.

Функция:

```python
detect_document_type(record, text, metadata, pii_result) -> str
```

Она формирует строку `content = f"{record.relative_path} {text}".lower()` и смотрит на путь, текст и категории ПДн.

Текущие типы:

| Тип | Условие |
|---|---|
| `согласие на обработку ПДн` | есть `согласие`, `обработ`, `персональн` |
| `скан паспорта` | есть `паспорт/passport` или `passport_rf`, а формат изображение/PDF |
| `водительское удостоверение` | категория `driver_license` или текст `водительское удостоверение` |
| `банковская карта или платежный документ` | есть `bank_card` или `cvv` |
| `медицинский документ` | есть `health` |
| `таблица с идентификаторами` | table_analysis с sensitive combo или табличный файл с 3+ категориями |
| `выгрузка или дамп` | есть `dump`, `backup`, `выгрузка`, `резервная копия` |
| `личная расписка` | есть `расписка`, `обязуюсь`, `получил денежные средства` |
| `счет` | есть `счет-фактура`, `счет на оплату`, `расчетный счет` |
| `накладная` | есть `накладная` |
| `приказ` | есть `приказ` |
| `договор` | есть `договор` |
| `акт` | regex `\bакт\b` |
| `изображение или скриншот` | расширение `.jpg`, `.jpeg`, `.png`, `.gif` |
| `неизвестный документ` | fallback |

Ограничение: порядок условий влияет на результат. Например документ с `health` может стать `медицинский документ`, даже если это публичная политика с примером слова `анализ`. Улучшать можно добавлением negative-контекста и более строгих правил.

## Риск-скоринг

Файл: `src/risk/classifier.py`.

Функция:

```python
classify_risk(record, text, metadata, pii_result, document_type) -> RiskResult
```

### Базовые баллы за категории

Сейчас каждая найденная категория добавляет фиксированное число баллов один раз, независимо от `count`.

```python
CATEGORY_POINTS = {
    "passport_rf": 5,
    "bank_card": 5,
    "cvv": 5,
    "snils": 4,
    "inn": 4,
    "mrz": 4,
    "health": 4,
    "religion": 4,
    "political_views": 4,
    "nationality": 4,
    "race": 4,
    "biometric": 4,
    "address": 3,
    "birth_date": 3,
    "birth_place": 3,
    "driver_license": 4,
    "phone": 2,
    "email": 2,
    "full_name": 2,
    "bank_account": 3,
    "bik": 2,
}
```

Пример reason:

```text
passport_rf: 1 found (+5)
```

Важно: `count` сейчас используется только в тексте причины, но не умножает баллы. Массовость учитывается отдельными правилами: плотность ПДн и `table_analysis`.

### Дополнительные положительные признаки

#### Подозрительный путь или имя файла

Если `record.relative_path.lower()` содержит любое слово из `SUSPICIOUS_PATH_KEYWORDS`, добавляется `+3`.

Текущий список:

```python
[
    "temp",
    "tmp",
    "backup",
    "old",
    "личное",
    "сканы",
    "scan",
    "выгрузки",
    "dump",
    "passport",
    "паспорт",
    "snils",
    "снилс",
    "card",
    "карта",
    "копия",
    "photo",
    "фото",
]
```

#### Скан или изображение с чувствительными ПДн

`+4`, если:

- `metadata.get("possible_scanned_pdf")`;
- или файл является изображением и категории пересекаются с `SENSITIVE_CATEGORIES`.

#### Dump/backup/export context

`+4`, если текст или путь содержит:

```text
dump
backup
выгрузка
резервная копия
```

#### Высокая плотность ПДн

`+3`, если:

```python
total_findings >= 10 and text_len < 20000
```

То есть в коротком/среднем документе найдено много PII-сигналов.

#### Табличный файл с несколькими идентификаторами

`+4`, если файл `.csv`, `.xlsx`, `.xls`, `.parquet`, `.json` и в нем есть минимум 3 категории из:

```python
{"full_name", "passport_rf", "snils", "inn", "phone", "address", "bank_card"}
```

#### Табличные агрегаты

Если `table_analysis.status == "ok"`:

| Условие | Баллы |
|---|---:|
| `rows_with_pii >= 10` | `+3` |
| `rows_with_sensitive_pii >= 3` | `+4` |
| `rows_with_sensitive_combo > 0` | `+5` |
| `len(sensitive_columns) >= 3` | `+3` |

### Снижение риска за бизнес-контекст

`BUSINESS_CONTEXT_KEYWORDS` в `src/pii_detection/dictionaries.py`:

```python
[
    "договор",
    "стороны",
    "исполнитель",
    "заказчик",
    "счет-фактура",
    "накладная",
    "акт",
    "приказ",
    "распоряжение",
    "ооо",
    "кпп",
    "юридический адрес",
    "главный бухгалтер",
]
```

Если есть бизнес-контекст и при этом нет категорий:

```python
{"bank_card", "cvv", "mrz", "health", "biometric"}
```

то `score -= 4`.

Дополнительно, если `document_type` один из:

```python
{"счет", "акт", "накладная", "договор", "приказ"}
```

и категории не выходят за набор:

```python
{"full_name", "phone", "email", "address", "inn", "bik", "bank_account"}
```

то `score -= 3`.

Смысл: договоры, акты, счета и приказы могут легитимно содержать обычные реквизиты, ФИО, контакты, адреса, ИНН, БИК и расчетный счет.

### Уровни риска

Пороги задаются в `src/config.py`:

```python
MEDIUM_RISK_THRESHOLD = 6
HIGH_RISK_THRESHOLD = 11
```

Логика:

```python
if score >= HIGH_RISK_THRESHOLD:
    level = "high"
elif score >= MEDIUM_RISK_THRESHOLD:
    level = "medium"
else:
    level = "low"
```

В `RiskResult` возвращается `score=max(score, 0)`, то есть отрицательный скор обнуляется только в финальном объекте. Но уровень считается до обнуления.

### Попадание в итоговый отчет

Это самая важная часть для кейса.

Файл попадает в отчет только если:

```python
include = level in {"medium", "high"} and (has_sensitive or suspicious_combo)
```

Где:

```python
has_sensitive = bool(categories & SENSITIVE_CATEGORIES)
table_has_sensitive_combo = table_analysis.rows_with_sensitive_combo > 0
suspicious_combo = (
    len(categories & {"full_name", "phone", "email", "address", "birth_date"}) >= 3
    and score >= MEDIUM_RISK_THRESHOLD
)
has_sensitive = has_sensitive or table_has_sensitive_combo
```

То есть файл не попадает в отчет только потому, что имеет `medium/high`. Нужен еще один из признаков:

- есть чувствительная категория;
- или табличные sensitive-combo;
- или сочетание обычных идентификаторов: ФИО + контакты/адрес/дата рождения в достаточном количестве.

## Выходные артефакты

Все директории создаются через `ensure_output_dirs` в `src/config.py`.

```text
output/
  extracted_texts/
  pii_findings/
  reports/
  logs/
```

### `output/extracted_texts/*.txt`

Содержит извлеченный текст файла.

Имя файла формируется через `safe_file_id(record)`:

```text
<slug-relative-path>__<sha1-12>.txt
```

`safe_file_id`:

- берет `record.relative_path`;
- заменяет неподходящие символы на `__`;
- добавляет SHA1-хэш первых 12 символов;
- ограничивает slug до 120 символов.

### `output/pii_findings/*.json`

Это промежуточный JSON по каждому обработанному файлу.

Пример структуры:

```json
{
  "file_path": "C:\\...",
  "relative_path": "politika_konfidencialnosti.pdf",
  "file_format": ".pdf",
  "categories": {
    "inn": {
      "count": 1,
      "samples_masked": ["77***18"]
    },
    "address": {
      "count": 9,
      "samples_masked": ["ад***с", "***"]
    }
  },
  "features": {
    "has_passport_and_snils": false,
    "has_card_and_phone": false,
    "has_full_identity_bundle": false,
    "unique_persons": 0,
    "pdn_density": 1.207
  },
  "metadata": {
    "extraction": {
      "pages": 3,
      "extractor": "pdfplumber"
    },
    "validation": {
      "inn": {
        "candidates": 1,
        "valid": 1,
        "rejected": 0
      }
    }
  }
}
```

Назначение этого JSON:

- отладка детектора ПДн;
- проверка ложных срабатываний;
- анализ того, почему риск потом получился высоким/низким;
- база для будущей ML/feature engineering логики.

### `output/reports/final_report.json`

Это итоговый JSON по файлам, которые вошли в отчет.

Структура:

```json
{
  "stats": {
    "total_files": 15,
    "processed_files": 15,
    "skipped_files": 0,
    "error_files": 0
  },
  "items": [
    {
      "path": "C:\\...",
      "relative_path": "...",
      "file_format": ".pdf",
      "document_type": "согласие на обработку ПДн",
      "pii_categories": ["address", "inn"],
      "finding_counts": {
        "inn": 1,
        "address": 9
      },
      "features": {
        "has_passport_and_snils": false,
        "has_card_and_phone": false,
        "has_full_identity_bundle": false,
        "unique_persons": 0,
        "pdn_density": 1.207
      },
      "risk_level": "medium",
      "risk_score": 7,
      "reasons": [
        "inn: 1 found (+4)",
        "address: 9 found (+3)"
      ],
      "recommendation": "...",
      "table_analysis": null,
      "extracted_text_path": "output/extracted_texts/...",
      "pii_findings_path": "output/pii_findings/..."
    }
  ]
}
```

Финальный отчет содержит:

| Поле | Смысл |
|---|---|
| `path` | Полный путь к исходному файлу |
| `relative_path` | Путь относительно входной папки |
| `file_format` | Расширение файла |
| `document_type` | Предполагаемый тип документа |
| `pii_categories` | Список найденных категорий ПДн |
| `finding_counts` | Количество находок по категориям |
| `features` | Фичи уровня документа из `PIIResult` |
| `risk_level` | `low`, `medium`, `high`, но в отчете обычно `medium/high` |
| `risk_score` | Числовой скор |
| `reasons` | Пошаговое объяснение начисления/снятия баллов |
| `recommendation` | Рекомендация для ручной проверки |
| `table_analysis` | Табличные агрегаты, если файл табличный |
| `extracted_text_path` | Путь к извлеченному тексту |
| `pii_findings_path` | Путь к промежуточному PII JSON |

### `output/reports/final_report.csv`

CSV имеет колонки, требуемые кейсом:

```text
путь
формат_файла
тип_документа
категории_ПДн
количество_находок
риск_утечки
обоснование
рекомендация
```

Кодировка `utf-8-sig`, чтобы Excel корректнее открывал русские заголовки.

### `output/reports/final_report.md`

Markdown-таблица с краткой статистикой и теми же основными полями.

### `output/logs/processing_log.jsonl`

JSONL-лог обработки.

Каждая строка:

```json
{
  "timestamp": "2026-05-20T15:05:16.507430+00:00",
  "file_path": "C:\\...",
  "stage": "pipeline",
  "status": "ok",
  "message": "risk=high; score=11"
}
```

Стадии:

- `scan`;
- `text_extraction`;
- `pipeline`.

## Как читать итоговые результаты

Для анализа конкретного файла лучше смотреть сразу три артефакта:

1. `output/extracted_texts/<id>.txt` - что реально увидел парсер.
2. `output/pii_findings/<id>.json` - какие ПДн и фичи были найдены.
3. `output/reports/final_report.json` - если файл вошел в итоговый отчет, почему и с каким риском.

Если файл не попал в `final_report.json`, но есть в `pii_findings`, значит он был обработан, но `classify_risk(...).include_in_report` вернул `False`.

Если файла нет в `pii_findings`, значит:

- он был пропущен scanner-ом;
- или экстрактор вернул `skipped/error`;
- или pipeline упал до записи PII JSON.

Проверять причину нужно в `output/logs/processing_log.jsonl`.

## Текущие сильные стороны

- Поддерживается много форматов: PDF, Office, таблицы, HTML, изображения.
- Есть fallback-экстракторы, поэтому `docling` не является единственной точкой отказа.
- Есть валидация банковских карт, СНИЛС и ИНН.
- Есть маскирование samples, полные ПДн не пишутся в JSON.
- Есть контекстное отличие паспорта от ИНН: 10-значный валидный ИНН не должен дублироваться как `passport_rf`.
- Есть отдельный табличный анализ строк/колонок.
- Итоговый отчет не равен списку всех файлов с ПДн: есть риск-скоринг и include-фильтр.

## Текущие слабые места и осторожности для будущего агента

### 1. `address` сейчас словарный и шумный

Категория `address` может срабатывать на слово `адрес`, `дом`, `улица`, `квартира`, но это не всегда реальный адрес. В публичных политиках и договорах слово `адрес` часто встречается много раз.

Возможные улучшения:

- добавить regex адресов с городом/улицей/домом;
- разделить `address_keyword` и `address_value`;
- учитывать плотность адресов только для `address_value`;
- уменьшить вес `address` в `CATEGORY_POINTS`.

### 2. `health` может ловить нерелевантный `анализ`

Слово `анализ` часто встречается в обычных документах. Сейчас оно дает категорию `health`.

Возможные улучшения:

- заменить слово `анализ` на более медицинские фразы: `анализ крови`, `анализ мочи`, `результаты анализов`;
- добавить negative context: `анализ рынка`, `анализ данных`, `финансовый анализ`, `SWOT-анализ`;
- создать отдельную категорию `health_keyword_weak`.

### 3. ИНН юридического лица и ИНН физического лица имеют разный риск

Сейчас `inn` одна категория для 10 и 12 цифр.

Возможные улучшения:

- разделить на `inn_legal` и `inn_person`;
- 10-значный ИНН юрлица считать менее чувствительным, особенно рядом с `ООО`, `КПП`, `ОГРН`, `юридический адрес`;
- 12-значный ИНН физлица оставить чувствительным идентификатором.

### 4. Паспортный generic regex все еще может ловить случайные 10 цифр

Сейчас валидные ИНН отфильтрованы, но любые прочие 10 цифр могут остаться `passport_rf`.

Возможные улучшения:

- сделать generic `passport_rf` слабой категорией;
- добавлять сильный `passport_rf` только при контексте `паспорт/серия/номер/выдан`;
- учитывать позицию и соседние слова;
- валидировать серию паспорта через допустимые диапазоны регионов, если нужно.

### 5. `full_name` ограничен списком имен

Редкие имена и нерусские имена могут пропускаться.

Возможные улучшения:

- расширить список имен;
- добавить поддержку латиницы;
- подключить Natasha/Slovnet или другую NER-модель;
- учитывать контекст `ФИО`, `заявитель`, `получатель`, `сотрудник`.

### 6. Баллы за категории не зависят от `count`

Сейчас `passport_rf: 1` и `passport_rf: 100` дают одинаковые `+5`, если не сработала табличная логика или высокая плотность.

Возможные улучшения:

- добавить capped contribution по count;
- например `+min(5, log(count + 1))`;
- отдельно усиливать массовые паспорта/СНИЛС/карты.

### 7. JSON не анализируется как таблица

`extract_json` собирает текст, но `table_analyzer` не запускается для `.json`.

Возможные улучшения:

- добавить структурный анализ JSON-массивов объектов;
- считать строки JSON как records;
- строить `pii_columns` по ключам.

### 8. Видео сейчас пропускается

Видео перечислено в config, но scanner намеренно пропускает `VIDEO_EXTENSIONS`.

Возможные улучшения:

- извлекать кадры через `opencv`/`ffmpeg`;
- OCR по ключевым кадрам;
- метаданные через `ffprobe`.

### 9. Бизнес-контекст слишком грубый

Сейчас наличие слов `договор`, `акт`, `приказ`, `ООО` снижает риск, если нет некоторых чувствительных категорий.

Возможные улучшения:

- выделить типовые легитимные документы отдельным classifier-ом;
- отличать договор с реквизитами юрлица от скана паспорта в приложении;
- учитывать директорию и соседние файлы.

## Рекомендуемая стратегия улучшений

### Улучшение точности ПДн

1. Разделить слабые keyword-категории и сильные value-категории.
2. Разделить ИНН на `inn_legal` и `inn_person`.
3. Сделать `passport_rf` контекстно-зависимым или добавить уровень уверенности.
4. Уточнить `health`.
5. Расширить ФИО или подключить NER.

### Улучшение фичей документа

Добавить в `build_pii_features`:

- `total_findings`;
- `sensitive_findings`;
- `category_count`;
- `sensitive_category_count`;
- `has_payment_bundle`;
- `has_government_id_bundle`;
- `has_contact_bundle`;
- `text_length`;
- `file_size_bytes`;
- `is_image_or_scan`;
- `is_structured`;
- `business_keyword_count`;
- `suspicious_path_keyword_count`;
- `legal_entity_context`;
- `person_context`.

### Улучшение табличных фичей

Добавить:

- `pii_row_ratio = rows_with_pii / rows_analyzed`;
- `sensitive_row_ratio`;
- `combo_row_ratio`;
- количество уникальных ФИО/телефонов/email;
- определение заголовков вместо `header=None`;
- анализ типов колонок по названиям: `фио`, `паспорт`, `снилс`, `телефон`, `email`;
- отдельный парсер JSON-массивов.

### Улучшение риска

В `classify_risk` стоит перейти от простых баллов к двум измерениям:

```text
pii_sensitivity_score
context_suspicion_score
```

Например:

- `pii_sensitivity_score` отвечает за состав ПДн;
- `context_suspicion_score` отвечает за неуместность хранения.

Файл попадает в отчет, если оба измерения достаточно высокие. Это лучше соответствует кейсу: сам факт наличия ПДн не равен утечке.

## Минимальные проверки после правок

После изменения кода желательно выполнить:

```powershell
cd C:\Users\Admin\Desktop\хакатон\Отправка
..\venv\Scripts\python.exe -m compileall src
```

Тест на одном небольшом каталоге:

```powershell
..\venv\Scripts\python.exe main.py --input-dir "share/share/Документы партнеров" --output-dir output_test
```

Проверить:

- `output_test/logs/processing_log.jsonl`;
- `output_test/pii_findings/*.json`;
- `output_test/reports/final_report.json`;
- нет ли массовых ложных `passport_rf` на ИНН юрлиц;
- не попадают ли публичные политики и обычные договоры в high без сильных причин;
- попадают ли сканы документов, дампы и таблицы с наборами идентификаторов.

## Краткий mental model для агента

Если нужно улучшать парсер, держать в голове такую модель:

```text
extracted_text = "что удалось прочитать из файла"
pii_categories = "какие типы ПДн или PII-сигналы обнаружены"
features = "сводка состава и плотности ПДн"
document_type = "на что похож файл"
risk_score = "насколько опасен состав данных + контекст"
include_in_report = "достаточно ли файл подозрителен, чтобы показать человеку"
```

Критически важно: улучшения не должны превращать итоговый отчет в список всех документов с любыми ПДн. Нужно повышать способность отличать легитимные деловые документы от неуместных сканов, выгрузок, дампов, личных копий и таблиц с избыточными идентификаторами.

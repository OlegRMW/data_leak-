# Итоговый отчет по высокорисковым файлам

Подход: рекурсивное сканирование, извлечение текстового слоя, поиск категорий ПДн, прозрачный риск-скоринг.

- Всего файлов: 15
- Обработано: 15
- Пропущено: 0
- Ошибок: 0
- В отчете: 5

| Путь | Формат | Тип документа | Категории ПДн | Риск | Обоснование | Рекомендация |
|---|---|---|---|---|---|---|
| C:\Users\Admin\Desktop\hackaton\Отправка\share\share\Документы партнеров\%D0%92%D1%81%D0%B5%D1%80%D0%BE%D1%81%D1%81%D0%B8%D0%B9%D1%81%D0%BA%D0%B0%D1%8F_%D0%BF%D0%B5%D1%80%D0%B5%D0%BF%D0%B8%D1%81%D1%8C_%D0%B6%D0%B8%D0%B2%D0%BE%D1%82%D0%BD%D1%8B%D1%85.pdf | .pdf | медицинский документ | address, health | medium (10) | address: 35 found (+3); health: 1 found (+4); High PII density (+3) | Ручная проверка; уточнить основание хранения и необходимость маскирования или переноса. |
| C:\Users\Admin\Desktop\hackaton\Отправка\share\share\Документы партнеров\politika_konfidencialnosti.pdf | .pdf | согласие на обработку ПДн | address, inn, passport_rf | high (11) | passport_rf: 1 found (+5); inn: 1 found (+4); address: 9 found (+3); High PII density (+3); Formal business context (-4) | Ручная проверка в первую очередь; при подтверждении перенести в защищенный контур или удалить при отсутствии основания хранения. |
| C:\Users\Admin\Desktop\hackaton\Отправка\share\share\Документы партнеров\rules.pdf | .pdf | согласие на обработку ПДн | address, email, health, inn, passport_rf, phone | high (20) | email: 3 found (+2); phone: 1 found (+2); passport_rf: 1 found (+5); inn: 1 found (+4); address: 10 found (+3); health: 1 found (+4) | Ручная проверка в первую очередь; при подтверждении перенести в защищенный контур или удалить при отсутствии основания хранения. |
| C:\Users\Admin\Desktop\hackaton\Отправка\share\share\Документы партнеров\Sport24_Mediakit_2024.pdf | .pdf | медицинский документ | address, email, full_name, health | high (11) | email: 1 found (+2); full_name: 1 found (+2); address: 1 found (+3); health: 1 found (+4) | Ручная проверка в первую очередь; при подтверждении перенести в защищенный контур или удалить при отсутствии основания хранения. |
| C:\Users\Admin\Desktop\hackaton\Отправка\share\share\Документы партнеров\version-090924.pdf | .pdf | согласие на обработку ПДн | address, bank_account, bik, email, health, inn, passport_rf | high (23) | email: 1 found (+2); passport_rf: 9 found (+5); inn: 9 found (+4); bik: 1 found (+2); bank_account: 1 found (+3); address: 39 found (+3); health: 1 found (+4) | Ручная проверка в первую очередь; при подтверждении перенести в защищенный контур или удалить при отсутствии основания хранения. |

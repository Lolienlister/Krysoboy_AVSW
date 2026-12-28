# «Крысобой» — AVSW (C++17)

Учебный проект антивирусного программного обеспечения для Windows. Репозиторий содержит три взаимосвязанных режима: сигнатурный анализ, эвристический анализ и анализ сетевого трафика.

## Возможности

### Сигнатурный анализ
- вычисление SHA-256 файлов;
- сравнение с локальной базой `signatures.db`;
- рекурсивное сканирование каталогов.

### Эвристический анализ
- статическое исследование образца (до 4 МиБ);
- проверка признаков PE и подозрительных строк API/команд;
- оценка энтропии PE-образца и расположения во временном каталоге;
- анализ доступных путей исполняемых файлов запущенных процессов Windows;
- контроль создания и изменения файлов посредством периодического сравнения метаданных;
- проверка Authenticode-подписи PE-файлов через Windows Trust API;
- снижение оценки для файлов с действительной подписью издателя, совпадающего со встроенным списком Microsoft.

### Анализ сетевого трафика
- перехват трафика выбранного локального интерфейса через Npcap/libpcap API;
- разбор Ethernet, VLAN 802.1Q/802.1ad, IPv4 и IPv6;
- разбор TCP и UDP заголовков;
- агрегация двунаправленных потоков по протоколу, адресам и портам;
- сводка количества пакетов/байтов, примеры разобранных пакетов и наиболее активные потоки;
- эвристические индикаторы TCP SYN port scan, длинных/высокоэнтропийных DNS-имён и высокой UDP-активности.

Сетевой модуль работает в течение выбранного интервала (от 5 до 300 секунд, по умолчанию 30). Во время захвата каждый полученный пакет сразу отображается в консоли: порядковый номер, время от начала захвата, протокол, адреса и порты источника/назначения (когда доступны), размер кадра. При достижении эвристических порогов модуль также немедленно выводит предупреждения: возможное TCP SYN-сканирование (20 различных портов или 50 адресов/портов от одного источника), подозрительная DNS-активность (очень длинное имя или не менее пяти подозрительных запросов), высокая UDP-активность (около 250 пакетов/с от одного источника). Каждое предупреждение одного типа для одного источника выводится один раз за сеанс, чтобы не засорять консоль. Полезная нагрузка пакетов в консоль не выводится. Захват ведётся без promiscuous mode: анализируется трафик, доступный выбранному сетевому интерфейсу самого компьютера; модуль не предназначен для перехвата чужого транзитного трафика. При очень высокой интенсивности трафика вывод каждого пакета может увеличить нагрузку на консоль и привести к потерям в буфере захвата. Перед началом захвата можно включить или отключить сохранение исходных пакетов в классический PCAP-файл. По умолчанию файл создаётся в каталоге `captures/` с временной меткой в имени; можно указать собственный путь. Существующий файл не перезаписывается. PCAP содержит исходные захваченные кадры, включая полезную нагрузку, если она попала в захват, поэтому файл может содержать чувствительные данные (например, незашифрованные запросы или внутренние адреса). Храните его локально и не публикуйте без проверки. Для DNS в консольном отчёте анализируются только метаданные имени запроса; сами доменные имена в отчёте не выводятся.

Сетевые индикаторы эвристические: сканирование портов, длинные DNS-имена и высокая UDP-активность могут встречаться и в легитимном ПО. Результат требует проверки и не является доказательством заражения. Сетевой модуль ничего не блокирует и не изменяет настройки сетевого интерфейса.

## Сборка

### Требования
- Windows 10/11;
- Visual Studio 2022 с компонентом **Desktop development with C++**;
- CMake 3.16+;
- компилятор с поддержкой C++17.

Сигнатурный и файловый эвристический анализ собираются без сторонних библиотек. Для живого сетевого захвата нужны **Npcap Runtime** и **Npcap SDK**.

1. Установите Npcap с официального сайта: https://npcap.com/#download
2. Загрузите Npcap SDK с той же страницы и распакуйте архив, например, в `C:\WpdPack`.
3. Убедитесь, что доступны `Include\pcap.h` и `Lib\x64\wpcap.lib`.
4. Сконфигурируйте и соберите проект из Developer PowerShell:

    cmake -S . -B build -DNPCAP_SDK_ROOT="C:/WpdPack"
    cmake --build build --config Release

Если SDK не найден, проект всё равно собирается, но пункт сетевого анализа сообщает, что захват отключён. Чтобы явно отключить поиск Npcap:

    cmake -S . -B build -DKRYSOBOY_ENABLE_NPCAP=OFF

Для запуска захвата Npcap Runtime должен быть установлен. Приложение добавляет стандартный каталог `%SystemRoot%\System32\Npcap` в поиск DLL и использует delay-load для `wpcap.dll`. При ошибке доступа попробуйте открыть терминал/программу с правами администратора. Некоторые сетевые интерфейсы или типы канального уровня могут быть недоступны; текущий анализатор ожидает Ethernet (`DLT_EN10MB`).



### Фиксированные пути для нагрузочного тестирования

Пути задаются при конфигурации CMake и больше не зависят от текущей рабочей директории Visual Studio:
- тестовый корпус: `<каталог проекта>/benchmark-data/small_100`;
- база сигнатур: `<каталог сборки>/signatures.db`.

CMake копирует `signatures.db` (либо `signatures.db.example`, если основной базы нет) в каталог сборки. Приложение выводит абсолютный путь к используемой базе и тестовому каталогу. Для применения изменений в путях нужно повторно сконфигурировать CMake; после генерации корпуса скриптом `tools/benchmark/New-BenchmarkCorpus.ps1` пункт нагрузочного тестирования автоматически использует `small_100`.

### Синтетическое тестирование сетевого анализатора

В пункте **4. Нагрузочное тестирование и телеметрия → 3. Синтетическое тестирование сетевого анализатора** доступен автономный тест без отправки пакетов в сеть. Генератор формирует Ethernet/IPv4/TCP/UDP кадры в памяти и передаёт их той же функции разбора `inspectPacket()`, которую использует захват Npcap.

Доступные профили:
- обычный TCP ACK;
- TCP SYN на разные порты (проверка эвристики сканирования);
- DNS-запросы с длинными высокоэнтропийными именами;
- UDP;
- смешанный профиль TCP/SYN/DNS/UDP.

Можно задать число пакетов от 1 000 до 1 000 000 и от 1 до 10 повторов. Отчёт включает количество обработанных пакетов, TCP/UDP/DNS-счётчики, эвристические срабатывания, время прохода, пакеты/с, условную скорость в Мбит/с, загрузку CPU процесса и Working Set. Поскольку пакеты генерируются непосредственно перед разбором, измеренное время включает **генерацию + анализ** и является end-to-end показателем этого программного конвейера, а не чистой стоимостью парсинга. Тест однопоточный и не передаёт пакеты через сетевой интерфейс.

Для этого режима требуется сборка с Npcap SDK: парсер в текущей архитектуре сетевого модуля компилируется вместе с поддержкой Npcap. При сборке без SDK режим сообщит о необходимости включить Npcap. Для сопоставимых результатов используйте Release, одинаковое число пакетов и несколько повторов; сравнивайте версии по среднему PPS и CPU. Синтетические результаты не следует трактовать как скорость захвата реального адаптера: в них отсутствуют драйвер, сетевой стек и аппаратные ограничения NIC.

## Интерпретация файловой эвристики

Оценка — это объяснимый индикатор риска, а не вердикт о заражении. Наличие строк `VirtualAlloc`, `WriteProcessMemory` или `CreateRemoteThread` не доказывает выполнение соответствующих действий. В текущей реализации статически ищутся строки в ограниченном образце файла.

Информационные признаки `.exe`, MZ и корректная структура PE сами по себе не увеличивают оценку. Комбинации межпроцессных API получают дополнительные баллы. Действительная Authenticode-подпись издателя Microsoft снижает оценку, но не обнуляет риск и не является гарантией безопасности.

Проверка подписи использует `WinVerifyTrust` с `WTD_CACHE_ONLY_URL_RETRIEVAL` и без проверки отзыва сертификатов (`WTD_REVOKE_NONE`): проверка опирается на доступную локальную информацию и не выполняет полноценную онлайн-проверку статуса отзыва. Список доверенных издателей ограничен именами `Microsoft Corporation` и `Microsoft Windows`; для промышленного антивируса этого недостаточно — потребуется более строгая проверка цепочки, идентификатора издателя и политики доверия.

Мониторинг каталога — опрос с интервалом 1 секунда и сравнение размера/времени изменения. Это не драйвер файловой системы и не блокировка операций. Очень быстрые изменения с одинаковыми метаданными могут быть пропущены.

### Уровни файлового риска

| Баллы | Уровень |
|---:|---|
| 0–1 | Не выявлен |
| 2–3 | Низкий |
| 4–6 | Средний |
| 7 и более | Высокий |

Каталожное сканирование выводит в перечень находок файлы с оценкой от 4 баллов. Анализ процессов имеет те же ограничения доступа, что и Windows API получения пути процесса; защищённые процессы могут быть пропущены.

## База сигнатур

Формат строки:

    SHA256|Имя угрозы|Описание

В репозитории находится демонстрационная запись EICAR (стандартный безопасный тестовый файл, не настоящий вирус). Не добавляйте в публичный репозиторий приватные базы, ключи или персональные данные.

## Структура

    include/       Заголовки основных модулей
    src/           Реализация модулей и точка входа
    database/      Документация по данным
    tests/         Безопасные тестовые сценарии

## Ограничения и безопасное тестирование

Проект предназначен для обучения и исследований. Не запускайте неизвестные образцы. Для испытаний используйте синтетические сетевые тесты, собственные программы и изолированную виртуальную машину. Автоматическое удаление, карантин, блокировка файлов и блокировка сетевых соединений не реализованы.

## Лицензия

Лицензия пока не назначена. До её добавления права на использование и распространение исходного кода остаются у правообладателя.


## Benchmarking and resource telemetry (Windows)

The main application menu includes **4. Нагрузочное тестирование и телеметрия**. It runs repeated signature or heuristic scans against a selected file/directory and reports elapsed time, files/s, MiB/s, process CPU utilization, current working set, and peak working set. Choose 1 or 2 in the submenu, provide a test path and 1–20 repetitions. The test uses the same scan implementations as the normal application modes; it does not generate synthetic files automatically. Use the corpus generator below to prepare safe test data.

The scripts in \`tools/benchmark/\` provide repeatable, inert workloads and process/system telemetry. They do not claim antivirus detection accuracy and do not run malware.

1. Generate synthetic files:
   \`powershell -ExecutionPolicy Bypass -File .\\tools\\benchmark\\New-BenchmarkCorpus.ps1\`
2. Record an idle baseline for 60 seconds with Krysoboy closed:
   \`powershell -ExecutionPolicy Bypass -File .\\tools\\benchmark\\Measure-Krysoboy.ps1 -DurationSeconds 60\`
3. For each AVSW mode, start the collector first, then launch Krysoboy and perform exactly one workload before the collector ends:
   \`powershell -ExecutionPolicy Bypass -File .\\tools\\benchmark\\Measure-Krysoboy.ps1 -DurationSeconds 180\`
   The collector samples every second. Start the selected mode immediately after the collector says it is ready.
4. Signature test: select menu item 1, use \`signatures.db\`, and scan one generated corpus directory (e.g. \`benchmark-data\\small_1000\`). Repeat for each corpus size and the large-file set.
5. Heuristic test: select menu item 2, then item 1, and scan the same corpus directories. Repeat each workload at least three times.
6. Network test: select menu item 3 and capture for 60–120 seconds while generating ordinary, authorized traffic on the test PC. Record the chosen interface and whether PCAP saving and per-packet console output were enabled. Do not generate traffic against third-party systems.
7. Keep each run's CSV/JSON in a separate folder/name so modes and test sizes are not mixed. Record build type (Release), commit SHA, Windows version, CPU model, RAM, Npcap version, interface, and workload.

The telemetry CSV contains timestamp, process CPU percentage (normalized to total logical CPU capacity), system CPU, working set/private bytes, threads, handles, process I/O rates, and system-wide network interface rates. Network rates are system-wide, not attributable to Krysoboy. The JSON summary reports average/peak CPU and RAM. Run a no-Krysoboy baseline separately; subtracting baseline system CPU can help estimate incremental load but is not a substitute for controlled repeated measurements.

Recommended report metrics: elapsed scan time, files/s, MiB/s, CPU average/peak, RAM average/peak, disk read/write throughput, network throughput, and packet capture loss if Npcap reports it. Current CLI output does not expose a machine-readable scan duration or bytes processed, so record start/end times and corpus totals manually until dedicated benchmark instrumentation is added. Do not present synthetic workload results as general real-world antivirus performance.

Run PowerShell scripts only on a trusted local test directory. The generated corpus is safe inert data. Network capture may include sensitive traffic; keep PCAP files local.

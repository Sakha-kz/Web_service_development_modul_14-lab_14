# CSE5032 · Модуль 14 · Защищённые задачи

Лабораторная работа. Проверка учётных данных через bcrypt, JWT с HS256 и разграничение доступа к задачам. Срок JWT — **60 минут**.

Нужен **Go 1.23+**. Выбранные версии библиотек закреплены в `go.mod`. Все команды запускаются из папки проекта.

## Подготовка PostgreSQL

Создай пустую базу secure_tasks_db и один раз выполни `sql/init.sql` в этой базе через Query Tool в pgAdmin. Те же действия через psql из папки проекта:

```powershell
& 'C:\Sakha\bin\psql.exe' -h 127.0.0.1 -U postgres -d postgres -c "CREATE DATABASE secure_tasks_db;"
& 'C:\Sakha\bin\psql.exe' -h 127.0.0.1 -U postgres -d secure_tasks_db -v ON_ERROR_STOP=1 -f .\sql\init.sql
```

Если psql находится в PATH, вместо полного пути можно написать `psql`. Подключение задаётся в этом же PowerShell. Замени `PASSWORD` на пароль PostgreSQL, закодированный для URL, если в нём есть спецсимволы.

```powershell
$env:DATABASE_URL = 'postgres://postgres:PASSWORD@127.0.0.1:5432/secure_tasks_db?sslmode=disable'
go mod tidy
```

Создай администратора служебной командой. Например, в PowerShell 7:

```powershell
$env:ADMIN_USERNAME = 'admin14'
$env:ADMIN_PASSWORD = Read-Host 'Пароль администратора API (8–72 байта)' -MaskInput
try {
    go run . create-admin
} finally {
    Remove-Item Env:ADMIN_PASSWORD
}
```

Учётная запись создаётся один раз. Если логин уже занят, команда вернёт ошибку. Обычных пользователей зарегистрируй через интерфейс или `POST /auth/register`. Для защиты создай двух: `student1` и `student2`.

## Запуск сервиса

Сгенерируй секрет в PowerShell и запусти Go в том же терминале:

```powershell
$jwtBytes = New-Object byte[] 32
$jwtRng = [Security.Cryptography.RandomNumberGenerator]::Create()
$jwtRng.GetBytes($jwtBytes)
$jwtRng.Dispose()
$env:JWT_SECRET = [Convert]::ToBase64String($jwtBytes)
go run .
```

Открой [http://localhost:8092/ui](http://localhost:8092/ui). Остановка — `Ctrl+C`. Порт можно заменить через `PORT`. Сервис слушает адрес `127.0.0.1`.

У пользователей и записей постоянное хранение в PostgreSQL. При смене JWT_SECRET потребуется войти заново.

## Маршруты

| Метод | Путь | Доступ | Успех |
| --- | --- | --- | --- |
| POST | `/auth/login` | Публичный | 200, JWT |
| GET | `/tasks` | User видит свои, Admin видит все | 200 |
| POST | `/tasks` | Вошедшие пользователи | 201 |
| DELETE | `/tasks/{id}` | Только Admin | 204 |
| POST | `/auth/register` | Публичный, регистрация User | 201 |
| GET | `/tasks/{id}` | Владелец или Admin | 200 |
| PUT | `/tasks/{id}` | Владелец или Admin. Тело содержит `status` | 200 |
| GET | `/admin/statistics` | Только Admin | 200 |


`400` означает некорректный ввод, `401` — отсутствие действительной аутентификации, `403` — отсутствие прав, `404` — запись не найдена. Регистрация занятого логина возвращает `409`.

## Что показать на защите

1. В браузере отправь запрос списка как гость. В панели появится `401`.
2. Войди как `student1`. Выбери «Создать» и отправь запрос. В ответе `201` виден ID. Владелец определяется сервером по JWT.
3. Выбери «Список» и покажи `200`. Для действий со строкой подставляй её реальный ID вместо примерного `1`.
4. Под `student2` попробуй открыть или изменить чужую задачу. Сервер вернёт `403`. Под владельцем обнови статус на `completed`.
5. Попробуй удалить свою задачу под `student1`. Ожидается `403`. Под Admin покажи статистику, измени статус чужой задачи и удали её. Успешный DELETE вернёт `204`.

Панель показывает реальный метод, адрес, статус и JSON-ответ. Она скрывает значение токена. Для Postman или REST Client есть [requests.http](requests.http). Для запросов вне браузера передавай токен в заголовке `Authorization: Bearer <JWT>`.

## Как устроен код

| Файл | Назначение |
| --- | --- |
| `main.go` | Запуск, маршрутизация и HTTP-ответы |
| `auth.go` | Вход, выпуск и проверка JWT, роли |
| `resources.go` | Модель, валидация и HTTP-обработчики |
| `storage.go` | Параметризованный SQL, хранение хешей и служебное создание Admin |
| `web.html` | Браузерная демонстрация |
| `auth_test.go`, `access_test.go` | Проверки JWT и правил доступа |

```powershell
go test -v ./...
go vet ./...
```

Для интеграционного теста укажи `$env:TEST_DATABASE_URL` со строкой подключения к отдельной тестовой БД. Роль PostgreSQL должна иметь право CREATE SCHEMA. Тест создаёт временную схему, выполняет в ней SQL-инициализацию и удаляет её после завершения. Без переменной этот тест пропускается.

[Разбор для защиты](DESIGN_AND_ANSWERS.md) · [Состояние проверки](../README.md)

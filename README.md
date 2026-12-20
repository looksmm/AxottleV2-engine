# AxottleV2 Engine

Библиотека движка AxottleV2. Включает компиляцию конфигурации, локальный транспорт через Unix-сокет, контроль запуска дочернего процесса и подтверждения применения изменений.

## Сборка и проверка

Используйте версию Go из [go.mod](go.mod).

```sh
go test -race ./...
go vet ./...
```

Пакет `enginebridge` получает API от панели через интерфейс `Application`. Команда [axottle-engine](https://github.com/looksmm/AxottleV2/tree/main/cmd/axottle-engine) в основном проекте подключает базу данных, миграции и UI. Для сборки исполняемого файла используйте исходники основного проекта.

## Происхождение

Модуль выделен из [AxottleV2](https://github.com/looksmm/AxottleV2/tree/b2ef237f32927aed9dd56c83cb9b732658d4459d), открытого форка [Axottle/axottle](https://github.com/Axottle/axottle) на базе [looksmm/axottle](https://github.com/looksmm/axottle). Сохранены [авторство и лицензия MIT](LICENSE).

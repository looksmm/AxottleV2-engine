# AxottleV2 Engine

Движок [AxottleV2](https://github.com/looksmm/AxottleV2) собирается отдельно от панели. В этом репозитории находятся команда `axottle-engine`, транспорт по Unix-сокету, компилятор конфигураций, подтверждения применения и общие пакеты API и хранилища в `runtime/`. Для сборки требуется Go из [go.mod](go.mod). Node.js и веб-интерфейс не требуются.

```sh
go mod verify
go test -race ./...
go vet ./...
go build -mod=readonly -trimpath -o axottle-engine ./cmd/axottle-engine
./axottle-engine version
```

Команда `serve` предназначена для запуска под управлением ядра через частный Unix-сокет. Она принимает `AXOTTLE_ENGINE_SOCKET`, `AXOTTLE_DATA_DIR`, `AXOTTLE_DB_URL` и `AXOTTLE_SECRET_KEY`. Для тестов используйте отдельную PostgreSQL и временный каталог. Не указывайте рабочую базу данных. Не записывайте секреты в репозиторий.

Статические страницы обслуживает ядро. Код в `runtime/coreapi` также используется встроенным режимом панели. Сервисы интеграции с нодами в `internal/nativeengine` основного репозитория продолжают работать внутри панели. При обновлении движка запускайте межмодульные проверки из основного проекта.

## Происхождение

Библиотеки выделены из [AxottleV2](https://github.com/looksmm/AxottleV2/tree/b2ef237), команда и общие пакеты перенесены из [fb97b49](https://github.com/looksmm/AxottleV2/tree/fb97b49). AxottleV2 продолжает историю [Axottle/axottle](https://github.com/Axottle/axottle) и [looksmm/axottle](https://github.com/looksmm/axottle). Сохранены [авторство и лицензия MIT](LICENSE).

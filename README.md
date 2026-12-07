# pairwise-gesture-lock

## 领域

应用开发

## 主题

手势密码与锁屏

## 说明

验证按类型、错误按锁定、轨迹按相对坐标。

## 目录

- `mobile/__init__.py`
- `mobile/gesturelock.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_gesturelock.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。

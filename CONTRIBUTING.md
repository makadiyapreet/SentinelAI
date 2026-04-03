# Contributing to SentinelAI

Thank you for your interest in contributing to SentinelAI! This document provides guidelines and instructions for contributing.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Setup](#development-setup)
- [Making Changes](#making-changes)
- [Submitting Pull Requests](#submitting-pull-requests)
- [Code Style](#code-style)
- [Testing](#testing)
- [Documentation](#documentation)

## Code of Conduct

Please be respectful and constructive in all interactions. We're building security software to protect people, and we should treat each other with the same care.

## Getting Started

1. **Fork the repository** on GitHub
2. **Clone your fork** locally
3. **Set up the development environment** (see below)
4. **Create a branch** for your changes
5. **Make your changes** following our guidelines
6. **Submit a pull request**

## Development Setup

### Prerequisites

- Python 3.11+
- Node.js 18+
- Docker & Docker Compose
- Git

### Backend Setup

```bash
# Clone your fork
git clone https://github.com/YOUR_USERNAME/SentinelAI.git
cd SentinelAI

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# or: venv\Scripts\activate  # Windows

# Install dependencies
pip install -r backend/requirements.txt

# Install dev dependencies
pip install pytest pytest-cov pytest-asyncio black isort mypy ruff

# Run tests
pytest tests/ -v
```

### Frontend Setup

```bash
cd frontend

# Install dependencies
npm install

# Start dev server
npm run dev
```

### Full Stack with Docker

```bash
cd docker
cp .env.example .env
docker-compose up -d
```

## Making Changes

### Branch Naming

Use descriptive branch names:

- `feature/add-new-detection-rule`
- `fix/sql-injection-false-positive`
- `docs/update-api-reference`
- `refactor/improve-ml-pipeline`

### Commit Messages

Follow conventional commit format:

```
type(scope): description

[optional body]

[optional footer]
```

Types:
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation
- `style`: Formatting (no code change)
- `refactor`: Code restructuring
- `test`: Adding tests
- `chore`: Maintenance

Examples:
```
feat(detector): add NoSQL injection detection rule

fix(blocker): handle Redis connection timeout gracefully

docs(api): update endpoint documentation for /api/rules
```

### Code Organization

```
backend/
├── main.py          # FastAPI app entry point
├── config.py        # Configuration management
├── schemas.py       # Pydantic models
├── models.py        # SQLAlchemy models
├── database.py      # Database connections
├── detector.py      # Detection engine
├── blocker.py       # IP blocking
├── behavior.py      # Behavioral analysis
├── api_routes.py    # API endpoints
└── ...

frontend/
├── src/
│   ├── App.jsx
│   ├── pages/       # Page components
│   └── components/  # Reusable components
└── ...
```

## Submitting Pull Requests

### Before Submitting

1. **Run tests**: `pytest tests/ -v`
2. **Format code**: `black backend/` and `isort backend/`
3. **Type check**: `mypy backend/`
4. **Update docs** if needed
5. **Add tests** for new features

### PR Description Template

```markdown
## Description
Brief description of changes

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Breaking change
- [ ] Documentation update

## Testing
How did you test these changes?

## Checklist
- [ ] Tests pass locally
- [ ] Code follows style guidelines
- [ ] Documentation updated
- [ ] No new warnings
```

### Review Process

1. Maintainers will review your PR
2. Address any feedback
3. Once approved, maintainers will merge

## Code Style

### Python

We use:
- **Black** for formatting (line length: 100)
- **isort** for import sorting
- **Type hints** for all functions
- **Docstrings** for public functions

```python
def detect_attack(
    payload: str,
    rules: list[DetectionRule],
    *,
    include_ml: bool = True,
) -> DetectionResult:
    """
    Detect attacks in the given payload.
    
    Args:
        payload: The request payload to analyze
        rules: List of detection rules to apply
        include_ml: Whether to include ML-based detection
        
    Returns:
        DetectionResult with attack information
        
    Raises:
        ValueError: If payload is empty
    """
    ...
```

### JavaScript/React

We use:
- **Prettier** for formatting
- **ESLint** for linting
- **Functional components** with hooks

```jsx
/**
 * Display attack log entry
 */
function LogEntry({ log, onExplain }) {
  const [isExpanded, setIsExpanded] = useState(false);
  
  return (
    <div className="log-entry">
      ...
    </div>
  );
}
```

## Testing

### Backend Tests

```bash
# Run all tests
pytest tests/ -v

# Run specific test file
pytest tests/test_detector.py -v

# Run with coverage
pytest tests/ --cov=backend --cov-report=html

# Run specific test
pytest tests/test_detector.py::test_sql_injection -v
```

### Writing Tests

```python
import pytest
from detector import DetectionEngine

class TestSQLInjection:
    """Tests for SQL injection detection."""
    
    @pytest.fixture
    def detector(self):
        """Create a detector instance."""
        return DetectionEngine()
    
    def test_union_select(self, detector):
        """Test UNION SELECT detection."""
        payload = "id=1 UNION SELECT * FROM users"
        result = detector.detect(payload)
        
        assert result.is_attack
        assert "SQL_INJECTION" in result.attack_types
    
    @pytest.mark.parametrize("payload", [
        "' OR 1=1--",
        "'; DROP TABLE users;--",
        "1' AND SLEEP(5)--",
    ])
    def test_various_sql_patterns(self, detector, payload):
        """Test multiple SQL injection patterns."""
        result = detector.detect(payload)
        assert result.is_attack
```

### Frontend Tests

```bash
cd frontend
npm test
```

## Documentation

### Adding Documentation

- Update README.md for user-facing changes
- Update SETUP.md for setup/configuration changes
- Add docstrings to new functions
- Update API docs (auto-generated from docstrings)

### API Documentation

API documentation is auto-generated at `/docs` using OpenAPI. Ensure all endpoints have:

```python
@router.get("/endpoint", summary="Short description")
async def endpoint():
    """
    Longer description of what this endpoint does.
    
    Returns:
        Description of return value
    """
    ...
```

## Security Considerations

Since this is security software:

1. **Never commit secrets** (API keys, passwords)
2. **Validate all inputs** thoroughly
3. **Use parameterized queries** for database
4. **Log security events** appropriately
5. **Review for vulnerabilities** before submitting

### Reporting Security Issues

For security vulnerabilities, please email security@example.com instead of opening a public issue.

## Questions?

- Open an issue for bugs/features
- Start a discussion for questions
- Review existing issues before creating new ones

Thank you for contributing to SentinelAI! 🛡️

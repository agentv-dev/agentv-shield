package supply

import "strings"

// popular lists widely used package names per ecosystem: the names
// typosquatters imitate. A curated, offline list (no lookup needed).
var popular = map[string][]string{
	Npm: strings.Fields(`react react-dom next vue angular svelte express koa fastify hapi lodash underscore axios
		node-fetch request got superagent moment dayjs date-fns luxon chalk commander yargs inquirer ora debug
		dotenv cross-env rimraf mkdirp glob minimist uuid nanoid classnames prop-types redux react-redux zustand
		mobx typescript ts-node tsx esbuild webpack vite rollup parcel babel-core @babel/core eslint prettier
		jest mocha chai vitest sinon cypress playwright puppeteer jquery bootstrap tailwindcss postcss
		autoprefixer sass less styled-components emotion socket.io ws mongoose mongodb mysql mysql2 pg
		sequelize prisma typeorm knex redis ioredis jsonwebtoken bcrypt bcryptjs passport cors helmet
		body-parser cookie-parser multer morgan winston pino nodemon concurrently husky lint-staged
		semver colors async bluebird rxjs immer zod yup joi ajv graphql apollo-server electron
		@angular/core @vue/cli nuxt gatsby three d3 chart.js echarts openai @anthropic-ai/sdk langchain
		discord.js telegraf aws-sdk @aws-sdk/client-s3 firebase supabase stripe twilio nodemailer sharp
		canvas jsdom cheerio marked markdown-it highlight.js shelljs execa cross-spawn chokidar fs-extra
		archiver tar yaml js-yaml xml2js csv-parse papaparse lru-cache ms qs querystring path-to-regexp
		eventemitter3 web3 ethers bignumber.js`),
	PyPI: strings.Fields(`requests urllib3 numpy pandas scipy matplotlib seaborn scikit-learn tensorflow torch
		torchvision keras transformers datasets tokenizers openai anthropic langchain flask django fastapi
		uvicorn gunicorn starlette pydantic sqlalchemy alembic psycopg2 psycopg2-binary pymysql redis celery
		boto3 botocore awscli google-cloud-storage azure-storage-blob pytest pytest-cov tox nox black isort
		flake8 pylint mypy ruff coverage setuptools wheel pip virtualenv poetry click typer rich tqdm
		colorama pyyaml toml tomli jinja2 markupsafe werkzeug itsdangerous beautifulsoup4 lxml html5lib
		selenium playwright scrapy httpx aiohttp websockets grpcio protobuf cryptography pyopenssl paramiko
		bcrypt pyjwt python-dotenv python-dateutil pytz arrow pillow opencv-python imageio sympy networkx
		nltk spacy gensim xgboost lightgbm catboost jupyter notebook ipython ipykernel jupyterlab streamlit
		gradio dash plotly bokeh docker kubernetes ansible fabric invoke attrs six certifi idna
		charset-normalizer chardet packaging pyparsing typing-extensions simplejson ujson orjson msgpack
		marshmallow cachetools tenacity loguru sentry-sdk psutil pywin32 pyinstaller cython numba
		discord.py python-telegram-bot tweepy stripe twilio`),
	Crates: strings.Fields(`serde serde_json serde_derive tokio async-std futures reqwest hyper axum actix-web
		warp rocket clap structopt anyhow thiserror log env_logger tracing tracing-subscriber rand regex
		lazy_static once_cell chrono time uuid itertools rayon crossbeam parking_lot bytes base64 sha2
		hex ring rustls openssl sqlx diesel rusqlite redis tonic prost syn quote proc-macro2 libc
		winapi windows nix bitflags num-traits indexmap hashbrown smallvec memchr toml config dirs
		walkdir tempfile glob criterion proptest`),
	RubyGems: strings.Fields(`rails rack rake bundler rspec rspec-core minitest puma unicorn sinatra devise
		nokogiri activesupport activerecord actionpack json pg mysql2 sqlite3 redis sidekiq resque
		faraday httparty rest-client aws-sdk-core aws-sdk-s3 rubocop pry byebug capistrano thor
		jwt bcrypt omniauth pundit cancancan kaminari will_paginate sass sprockets webpacker jbuilder`),
	Go: strings.Fields(`github.com/gin-gonic/gin github.com/gorilla/mux github.com/labstack/echo/v4
		github.com/spf13/cobra github.com/spf13/viper github.com/sirupsen/logrus go.uber.org/zap
		github.com/stretchr/testify github.com/google/uuid github.com/golang-jwt/jwt/v5 gorm.io/gorm
		github.com/jackc/pgx/v5 github.com/go-sql-driver/mysql github.com/redis/go-redis/v9
		google.golang.org/grpc google.golang.org/protobuf github.com/aws/aws-sdk-go-v2
		github.com/prometheus/client_golang golang.org/x/net golang.org/x/sys golang.org/x/crypto
		github.com/gofiber/fiber/v2 github.com/go-chi/chi/v5 github.com/urfave/cli/v2 gopkg.in/yaml.v3`),
}

var popularSet = func() map[string]map[string]bool {
	m := map[string]map[string]bool{}
	for eco, names := range popular {
		m[eco] = map[string]bool{}
		for _, n := range names {
			m[eco][normalize(eco, n)] = true
		}
	}
	return m
}()

// normalize folds equivalent spellings: PyPI treats -, _ and . alike and
// ignores case (PEP 503); npm names are lower case.
func normalize(eco, n string) string {
	n = strings.ToLower(n)
	if eco == PyPI {
		n = strings.NewReplacer("_", "-", ".", "-").Replace(n)
	}
	return n
}

// Typosquat returns the popular name s imitates, or "" (s is itself
// popular or not close to any). Distance is Damerau-Levenshtein: 1 edit
// for names of 5+ characters, 2 for names of 12+, plus scope confusion
// (@typesnode vs @types/node) and suffix tricks (requests-py, lodash-js).
func Typosquat(eco, name string) (string, int) {
	set := popularSet[eco]
	if set == nil {
		return "", 0
	}
	n := normalize(eco, name)
	if set[n] {
		return "", 0
	}
	for _, suf := range []string{"-js", ".js", "js", "-py", "-python", "python-", "-node", "node-", "-dev", "-lib"} {
		var base string
		if strings.HasSuffix(suf, "-") && strings.HasPrefix(n, suf) {
			base = strings.TrimPrefix(n, suf)
		} else if strings.HasSuffix(n, suf) {
			base = strings.TrimSuffix(n, suf)
		}
		if base != "" && len(base) >= 4 && set[base] && !set[n] {
			return originalName(eco, base), 1
		}
	}
	best, bestD := "", 99
	for p := range set {
		if abs(len(p)-len(n)) > 2 {
			continue
		}
		max := 0
		switch {
		case len(p) >= 12:
			max = 2
		case len(p) >= 5:
			max = 1
		}
		if max == 0 {
			continue
		}
		// A short popular name plus a prefix or suffix is usually its own
		// project (preact, reactor), not a look-alike.
		// A doubled letter (expresss) is still a typo.
		if len(p) < 8 && len(n) > len(p) {
			if strings.HasSuffix(n, p) {
				if aff := n[:len(n)-len(p)]; len(aff) >= 2 || aff[0] != p[0] {
					continue
				}
			} else if strings.HasPrefix(n, p) {
				if aff := n[len(p):]; len(aff) >= 2 || aff[0] != p[len(p)-1] {
					continue
				}
			}
		}
		if d := dl(n, p, max); d <= max && d < bestD {
			best, bestD = p, d
		}
	}
	if best == "" {
		return "", 0
	}
	return originalName(eco, best), bestD
}

func originalName(eco, norm string) string {
	for _, n := range popular[eco] {
		if normalize(eco, n) == norm {
			return n
		}
	}
	return norm
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// dl is the optimal-string-alignment distance, stopping early above max.
func dl(a, b string, max int) int {
	ra, rb := []rune(a), []rune(b)
	prev2 := make([]int, len(rb)+1)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		rowMin := cur[0]
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			v := min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				v = min(v, prev2[j-2]+1)
			}
			cur[j] = v
			if v < rowMin {
				rowMin = v
			}
		}
		if rowMin > max {
			return max + 1
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return prev[len(rb)]
}

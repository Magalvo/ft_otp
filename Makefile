NAME    := ft_otp
VENV    := .venv
PYTHON  := $(VENV)/bin/python
STAMP   := $(VENV)/.installed

# `make` creates the virtual environment, installs `cryptography` into it
# and makes ./ft_otp executable. ft_otp finds .venv by itself afterwards.
all: $(STAMP)
	@chmod +x $(NAME)

$(STAMP): requirements.txt
	python3 -m venv $(VENV)
	$(PYTHON) -m pip install --quiet --upgrade pip
	$(PYTHON) -m pip install --quiet -r requirements.txt
	@touch $@

test: all
	$(PYTHON) -m unittest discover -s tests -v

clean:
	rm -f ft_otp.key ft_otp_qr.png
	find . -name __pycache__ -type d -prune -exec rm -rf {} +

fclean: clean
	rm -rf $(VENV)

re: fclean all

.PHONY: all test clean fclean re

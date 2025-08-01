
		<script nonce="<%= nonce %>">
			var createElementOriginal = document.createElement;

			document.createElement = function(type) {
				var element = createElementOriginal.apply(document, arguments);

				if (type === 'script') {
					element.setAttribute('nonce', '<%= nonce %>');
				}

				return element;
			};
		</script>

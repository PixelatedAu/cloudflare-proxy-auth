/* Pixelated Origin Lock admin helpers: copy buttons, show/hide secrets, confirmations. */
( function () {
	'use strict';
	var strings = window.pxolAdmin || {};

	document.addEventListener( 'click', function ( event ) {
		var target = event.target;

		if ( target.classList.contains( 'pxol-copy-button' ) ) {
			var container = target.closest( '.pxol-copy, .pxol-code' );
			var field = container && container.querySelector( '.pxol-copy-value' );
			if ( ! field ) {
				return;
			}
			var text = field.value;
			var done = function () {
				var original = target.textContent;
				target.textContent = strings.copied || 'Copied';
				setTimeout( function () {
					target.textContent = original;
				}, 1500 );
			};
			if ( navigator.clipboard && window.isSecureContext ) {
				navigator.clipboard.writeText( text ).then( done );
			} else {
				var temp = document.createElement( 'textarea' );
				temp.value = text;
				document.body.appendChild( temp );
				temp.select();
				document.execCommand( 'copy' );
				document.body.removeChild( temp );
				done();
			}
		}

		if ( target.classList.contains( 'pxol-toggle' ) ) {
			var input = target.closest( '.pxol-copy' ).querySelector( 'input' );
			var hidden = 'password' === input.type;
			input.type = hidden ? 'text' : 'password';
			target.textContent = hidden ? ( strings.hide || 'Hide' ) : ( strings.show || 'Show' );
		}
	} );

	document.addEventListener( 'submit', function ( event ) {
		if ( event.target.classList.contains( 'pxol-confirm' ) && ! window.confirm( strings.confirm || 'Are you sure?' ) ) {
			event.preventDefault();
		}
	} );

	document.addEventListener( 'change', function ( event ) {
		if ( 'radio' !== event.target.type ) {
			return;
		}
		var name = event.target.name;
		document.querySelectorAll( 'input[type="radio"]' ).forEach( function ( radio ) {
			if ( radio.name === name ) {
				var choice = radio.closest( '.pxol-choice' );
				if ( choice ) {
					choice.classList.toggle( 'is-selected', radio.checked );
				}
			}
		} );
	} );
}() );
